# FreeBSD: committed security and hardening fixes

Security-relevant fixes I reported and landed in FreeBSD. All of these are
**committed in the open** (FreeBSD Phabricator / git), so they are listed here.
Other FreeBSD findings are still under private coordination with the Security
Team and are not published until they are public.

I've split them honestly: a few are genuine memory-safety fixes; most are
hardening / defense-in-depth (they need root, `kldload`, a debug interface, or
malicious hardware — under FreeBSD's model they don't cross a trust boundary on
their own); and two are correctness fixes the maintainers consider harmless in
practice.

## Genuine memory-safety fixes

### su / login — heap over-read in the environment export filter
`usr.bin/su/su.c`, `usr.bin/login/login.c` — CWE-125. `ok_to_export()` /
`export()` read `s[n]` before `strncmp(s, *pp, n)` confirms `s` is `n` bytes long
(`n` is the length of a blocked variable name). A PAM environment entry shorter
than that name over-reads past its heap allocation. Fix: do the `strncmp()` first,
so it stops at the NUL terminator.
Commit `e1b5e1f9ddac`, [D61420](https://reviews.freebsd.org/D61420) (reviewed des, markj).

### cryptodev — key material left in freed kernel memory
`sys/opencrypto/cryptodev.c` — CWE-226/459. `/dev/crypto` cipher and MAC keys are
copied from userland and released with `free()`, leaving the key bytes in freed
kernel memory. Fix: `zfree()` so the key is cleared on teardown and on the setup
error path.
Commit `edaa6ba7be86`, [D61324](https://reviews.freebsd.org/D61324) (reviewed markj).

### bhyve — integer overflow in the gdb-stub qXfer parser
`usr.sbin/bhyve/gdb.c` — CWE-190. `doff + dlen` overflows `unsigned int` when both
are near `UINT_MAX`, taking the wrong branch and passing an unbounded length to
`append_binary_data()`. Reachable through bhyve's gdb debug socket (`-G`). Fix:
rewrite the comparison to avoid the addition.
Commit `5ce0ab735526`, [D60847](https://reviews.freebsd.org/D60847) (reviewed markj).

## Hardening / defense-in-depth (committed)

### ELF object linker — crafted `.ko` robustness series
`sys/kern/link_elf.c`, `sys/kern/link_elf_obj.c`. A series of bounds checks so a
malformed kernel object rejects cleanly (ENOEXEC) instead of reading/writing out
of bounds during `kldload`. Requires root (`kldload`), so hardening, not a
boundary crossing.

| Commit | Check |
|--------|-------|
| `8644c3bfe240` | relocation section `sh_info` bounds check ([D60937](https://reviews.freebsd.org/D60937)) |
| `f0683276b433` | `e_shstrndx` bounds check |
| `ad8f475be2c5` | `DT_HASH` offset bounds check |
| `35d9a9b2fa47`, `4e2c2842e6f7` | symbol name offsets |
| `4b1963dbb36f` | section name offsets |
| `e0f08341a68e` | dynamic section tables |
| `e4b9fec671b6` | section header validation |
| `097f6d7a5733` | off-by-one in symbol string-table index |
| `14d828a2ff6e` | guard `reltab`/`relatab` frees in unload (double-free) |

### axgbe — bound the sysctl debug register writes
`sys/dev/axgbe/xgbe-sysctl.c` — CWE-284/787. The register-R/W debug sysctls took an
arbitrary offset; now bounded. Requires root sysctl write.
Commit `5523a8ba6f61`, [D61339](https://reviews.freebsd.org/D61339).

### Smaller hardening
- `9b6ea599c955` — `rtprio*`: add Capsicum capability-mode checks.
- `9ab2bf0f4296` — `inetd`: use `snprintf()` in `inetd_setproctitle()`.
- `06abe08de45d` — `pam_exec`: fix the stderr close test, avoid a double close.

## Correctness fixes (committed; harmless in practice)

- **nfsserver COPY/CLONE** (`d5c2465af843`, [D60952](https://reviews.freebsd.org/D60952)) —
  the destination write check tested the source export's `NFSVNO_EXSTRICTACCESS`
  flag instead of the destination's. The maintainer (rmacklem) notes the flag is a
  placeholder nobody enables, so the fix is "harmless and mostly meaningless" —
  included for correctness, not as an exploitable bypass.
- **bsnmp short ASN.1 IpAddress** (`b5e57452b62e`, [D60923](https://reviews.freebsd.org/D60923)) —
  `asn_get_ipaddress_raw()` left `addr[len..3]` uninitialised; harmless for the
  in-tree consumers (they zero the PDU first), fixed for out-of-tree users.

## Still in review (accepted, not yet committed)

- **alc** Rx return descriptor bounds check ([D61340](https://reviews.freebsd.org/D61340)) — hardening against a malicious NIC.

## Disclosure / CVE

All committed in the open via FreeBSD Phabricator; links above. No CVEs pursued —
these are hardening / correctness, or were handled through FreeBSD's own process.
Several are AMD-sponsored FreeBSD contributions.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
