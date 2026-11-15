# FreeBSD kernel: hardening fixes and one authorization fix

Fixes I reported to the FreeBSD project and submitted upstream. These are the
ones handled **in the open** (public code review / pull request). Other FreeBSD
findings are under private coordination with the Security Team and are not listed
here until they are public.

Three of the four are **hardening fixes**: under FreeBSD's security model they
need a privilege (root / `kldload` / sysctl write) or control of a hardware
device the attacker would not normally have, so they do not cross a trust
boundary on their own. One (NFSv4.2 COPY/CLONE) is a real authorization bug.

| # | Component | Type | Severity (CVSS 4.0) | Class | Fix |
|---|-----------|------|---------------------|-------|-----|
| F2 | ELF object linker | OOB access (CWE-125/787) | 7.0 High | Hardening (root/`kldload`) | [D60937](https://reviews.freebsd.org/D60937) — accepted |
| F20 | NFSv4.2 server | Incorrect authorization (CWE-863) | 6.5 Medium | Security fix | [D60952](https://reviews.freebsd.org/D60952) — accepted |
| F28 | axgbe driver | Improper access control (CWE-284/787) | 7.8 High | Hardening (root/sysctl) | [PR #2488](https://github.com/freebsd/freebsd-src/pull/2488) |
| F29 | alc driver | OOB access (CWE-125/787) | 7.5 High | Hardening (malicious NIC) | [PR #2489](https://github.com/freebsd/freebsd-src/pull/2489) |

---

## F2 — ELF object linker `sh_info` out-of-bounds access

`sys/kern/link_elf_obj.c`. Loading a module via `kldload(2)` uses the ELF
section header `sh_info` field as an index into the section header table at
twelve sites (e.g. lines 422, 589-602, 861-866, 1172-1198) without checking it
against `hdr->e_shnum`. A crafted `.ko` with `sh_info >= e_shnum` reads/writes
past the section header array and panics the host.

**Class:** hardening — reaching it requires `kldload`, which is root-only and
already equivalent to full kernel control, so this is defense-in-depth, not a
privilege boundary crossing.

**Fix:** validate `sh_info < e_shnum` before every use.
Submitted as [reviews.freebsd.org/D60937](https://reviews.freebsd.org/D60937),
accepted by kib. Runtime-confirmed (host panic, 2026-10-19).

## F20 — NFSv4.2 COPY/CLONE cross-export write permission bypass

`sys/fs/nfsserver/`. The destination write-permission check for COPY (line 6042)
and CLONE (line 6271) is guarded by the **source** export's `-strictaccess` flag
(`exp`) instead of the **destination** export's (`toexp`). When the source export
is non-strict and the caller owns the source file, the destination permission
check is skipped entirely, so an authenticated client can write to files on a
strict-access export by routing through a non-strict one. COPY/CLONE also set
`retfh == 2`, which skips the `NFSERR_XDEV` cross-filesystem check, enabling the
cross-export path.

**Class:** real authorization bug (CWE-863) — an authenticated NFS client gains
unauthorized write access.

**Fix:** evaluate `NFSVNO_EXSTRICTACCESS(toexp)` (destination export) for the
destination check. Submitted as
[reviews.freebsd.org/D60952](https://reviews.freebsd.org/D60952), accepted by markj.

## F28 — axgbe sysctl arbitrary hardware register read/write

`sys/dev/axgbe/xgbe-sysctl.c`. The `xgmac_register`, `xpcs_register`,
`xprop_register` and `xi2c_register` sysctl nodes take a register offset and value
and pass them straight to `bus_write_4()` / `bus_read_4()` / MDIO with no bounds
check (and are `CTLFLAG_RWTUN`, enabled in production). Root/sysctl write can then
read or write any offset in the mapped PCI BAR.

**Class:** hardening — requires root sysctl-write; a defense-in-depth bound on a
debug interface.

**Fix:** bound the offset to the mapped register window in `get_val()`.
Submitted as [PR #2488](https://github.com/freebsd/freebsd-src/pull/2488).

## F29 — alc driver unvalidated RX descriptor index

`sys/dev/alc/if_alc.c`. `alc_rxeof()` takes a 12-bit RX descriptor index
(0-4095, via `RRD_RD_IDX`) from hardware DMA data and indexes `alc_rxdesc[]`,
which has only `ALC_RX_RING_CNT` (256) entries (line 3662). The initial index
from hardware is never checked against the ring size, so a malicious or
compromised NIC can supply an index `>= 256` and reach out of bounds.

**Class:** hardening — requires a malicious/compromised NIC; a defense-in-depth
check against untrusted hardware.

**Fix:** reject `rx_cons >= ALC_RX_RING_CNT` before the first array access.
Submitted as [PR #2489](https://github.com/freebsd/freebsd-src/pull/2489).

## Disclosure

- **Vendor:** FreeBSD. F2 and F20 via public code review (Phabricator); F28 and
  F29 via public pull requests. Other kernel findings are under private
  coordination with secteam@freebsd.org and are not published here.
- **CVE:** not pursued for the hardening fixes (no trust boundary crossed under
  FreeBSD's model). F20 handled through FreeBSD's own process.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
