# FreeBSD ELF linker: additional bounds-check hardening series

| | |
|---|---|
| **Project** | FreeBSD kernel — ELF linker |
| **Component** | `sys/kern/link_elf.c`, `sys/kern/link_elf_obj.c` |
| **Affected** | FreeBSD kernel; fixed in 16.0-CURRENT |
| **Type** | CWE-125 / CWE-787 (bounds) and CWE-415 (double free) |
| **Severity** | Low (hardening — requires `kldload`/root) |
| **Class** | Hardening |
| **Status** | Fixed (committed) |

## Summary

A series of bounds and consistency checks added to the kernel ELF linkers so a
malformed kernel object is rejected cleanly instead of causing out-of-bounds
access or a double free during `kldload`. These accompany the `sh_info`
([separate advisory](freebsd-elf-shinfo-oob.md)) and `DT_HASH`
([separate advisory](freebsd-elf-dthash-oob.md)) fixes.

## Fixes (committed)

| Commit | Check |
|--------|-------|
| `f0683276b433` | bounds-check `e_shstrndx` in `link_elf_load_file()` |
| `35d9a9b2fa47` | validate symbol name offsets (NUL-terminated string table required) |
| `4e2c2842e6f7` | validate symbol name offsets (link_elf_obj) |
| `4b1963dbb36f` | validate section name offsets |
| `e0f08341a68e` | bounds-check the dynamic section's tables |
| `e4b9fec671b6` | validate the section headers in `link_elf_load_file()` |
| `097f6d7a5733` | fix an off-by-one in the symbol string-table index check |
| `14d828a2ff6e` | guard `reltab`/`relatab` frees in `link_elf_unload_file()` (double free) |

## Details

Each site took an offset or index from a module's ELF structures (string-table
indices, section-name and symbol-name offsets, dynamic-section tables, the
section-header count) and used it without a consistency check, so a crafted `.ko`
could drive an out-of-bounds read or, in `link_elf_unload_file()`, free pointers
that were never allocated. The series validates each before use.

## Impact

Out-of-bounds reads and a potential double free during module load. All require
`kldload` (root), so hardening / defense-in-depth against malformed objects, not
a privilege-boundary crossing.

## Disclosure

- **Vendor:** FreeBSD, via public code review (Phabricator D61321, D61322, D61338,
  D61387–D61389, D61140, D61055, and related).
- **CVE:** not pursued (hardening).

## Timeline

- `2026-11-08` – `2026-11-11` — committed to FreeBSD main.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
