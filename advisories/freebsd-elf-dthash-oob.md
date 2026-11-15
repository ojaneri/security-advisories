# FreeBSD ELF linker: DT_HASH offset out-of-bounds read

| | |
|---|---|
| **Project** | FreeBSD kernel — ELF linker |
| **Component** | `sys/kern/link_elf.c` |
| **Affected** | FreeBSD kernel; fixed in 16.0-CURRENT |
| **Type** | CWE-125: Out-of-bounds Read |
| **Severity** | Low — CVSS 3.1 `AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:N/A:L` = 3.1 (hardening) |
| **Class** | Hardening — requires `kldload` (root) |
| **Status** | Fixed (committed) |

## Summary

The dynamic-linker path uses the `DT_HASH` dynamic-tag offset without checking it
against the mapped image size, allowing an out-of-bounds read while loading a
crafted module.

## Details

`sys/kern/link_elf.c` reads the hash table referenced by the `DT_HASH` dynamic
entry. The offset taken from the module's dynamic section was not bounds-checked
against the image, so a crafted `DT_HASH` value points the hash-table reads
outside the mapped object (read-only).

## Impact

Out-of-bounds read during module load. Read-only, and reachable only via
`kldload` (root), so defense-in-depth against a malformed object.

## Suggested fix (applied)

Bounds-check the `DT_HASH` offset against the image before use.

## Disclosure

- **Vendor:** FreeBSD, via public code review.
- **Public / fix:** commit `ad8f475be2c5`, [reviews.freebsd.org/D61323](https://reviews.freebsd.org/D61323).
- **CVE:** not pursued (hardening).

## Timeline

- `2026-11-09` — committed to FreeBSD main.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
