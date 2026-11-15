# FreeBSD ELF object linker: unchecked sh_info out-of-bounds access (host panic)

| | |
|---|---|
| **Project** | FreeBSD kernel — ELF object linker |
| **Component** | `sys/kern/link_elf_obj.c` |
| **Affected** | FreeBSD kernel; fixed in 16.0-CURRENT |
| **Type** | CWE-125 / CWE-787: Out-of-bounds Read/Write |
| **Severity** | Medium — CVSS 3.1 `AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H` = 4.4 (hardening; see class) |
| **Class** | Hardening — requires `kldload` (root) |
| **Status** | Fixed (committed); runtime-confirmed |

## Summary

Loading a crafted kernel object via `kldload(2)` uses the ELF section header
`sh_info` field as an array index without validating it against the section
count, causing an out-of-bounds access and an immediate host panic.

## Affected code

`sys/kern/link_elf_obj.c` — twelve sites use `sh_info` as an index into the
section header table without checking it against `hdr->e_shnum`, e.g.:

```c
shdr[shdr[i].sh_info].sh_addr        /* sh_info unchecked */
ef->reltab[rl].sec = shdr[i].sh_info
```

## Details

A `.ko` whose relocation sections carry `sh_info >= e_shnum` makes the linker read
(and store for later use) a section index past the end of the section header
array during `link_elf_load_file()` / `link_elf_preload_file()`. There is no
graceful error path, so the load panics the host.

## Impact

Host kernel panic (denial of service, affecting all processes/VMs on the host).
Reaching it requires `kldload`, which is root-only and already equivalent to full
kernel control — so this is **defense-in-depth** against a malformed object, not a
privilege-boundary crossing. Runtime-confirmed (host panic, 2026-10-19).

## Suggested fix (applied)

Validate `sh_info < e_shnum` before every use and reject the object with
`ENOEXEC` otherwise.

## Disclosure

- **Vendor:** FreeBSD, via public code review (kldload is not treated as a
  security boundary, so handled in the open rather than as an advisory).
- **Public / fix:** commit `8644c3bfe240`, [reviews.freebsd.org/D60937](https://reviews.freebsd.org/D60937) (accepted kib).
- **CVE:** not pursued (hardening).

## Timeline

- `2026-10-19` — runtime-confirmed host panic.
- `2026-11-08` — committed to FreeBSD main.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
