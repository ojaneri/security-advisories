# GIMP: integer overflow in IFF ILBM/ACBM parser leads to heap buffer overflow

| | |
|---|---|
| **Project** | GIMP (GNU Image Manipulation Program) |
| **Component** | `plug-ins/common/file-iff.c` — `deleave_indexed_row()`, `deleave_rgb_row()` |
| **Affected** | All versions with IFF support (compiled by default), prior to fix commit `f4a53574` |
| **Type** | CWE-190: Integer Overflow or Wraparound → CWE-122: Heap-based Buffer Overflow |
| **Severity** | High — CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = `7.8` |
| **Status** | Fixed |
| **CVE** | [CVE-2026-115790](https://www.cve.org/CVERecord?id=CVE-2026-115790) — assigned by Red Hat CNA |

## Summary

Integer overflows in the pixel deinterleaving functions of GIMP's IFF ILBM/ACBM
parser allow a crafted image file to trigger a heap buffer overflow when opened
in GIMP. The vulnerability exists because `deleave_indexed_row()` and
`deleave_rgb_row()` perform inline multiplication without overflow validation,
while the sibling function `deleave_ham_row()` in the same file correctly uses
`g_size_checked_mul()`.

## Affected code

`plug-ins/common/file-iff.c`, `deleave_indexed_row()` and `deleave_rgb_row()`:

```c
gint row_length = ((width + 15) / 16) * 2;
guchar *pixel_row = g_malloc0(row_length * 8 * nPlanes);
```

The `width` and `nPlanes` values are read from the BMHD chunk header and are
fully attacker-controlled. The multiplication `row_length * 8 * nPlanes` can
overflow on 32-bit systems (where `gsize` is 32-bit), causing `g_malloc0` to
allocate a small buffer. The subsequent pixel decoding loop then writes far past
the allocation boundary.

## Inconsistency with existing protections

The function `deleave_ham_row()` in the **same file** correctly uses overflow-
safe allocation:

```c
if (!g_size_checked_mul(&alloc_size, row_length, 8 * nPlanes))
 return;
guchar *pixel_row = g_malloc0(alloc_size);
```

This inconsistency proves the overflow risk was recognized but the fix was not
applied uniformly across all three deinterleaving functions.

## Impact

Heap corruption leading to potential arbitrary code execution when a user opens
a crafted IFF image file (.iff, .ilbm, .lbm) in GIMP. No authentication or
special configuration is required.

## Proof of concept

A crafted IFF file (`exploit_max.iff`, 1848 bytes) with malicious width/nPlanes
values in the BMHD header triggers the integer overflow during pixel
deinterleaving. Confirmed with AddressSanitizer. Crafted sample available on
request; not published inline.

## Fix

GNOME developer Alx Sa applied the fix on 2026-10-26 in commit
[`f4a53574`](https://gitlab.gnome.org/GNOME/gimp/-/commit/f4a535744ba5a9162d99174c2db7b30657b1fcbd)
on GIMP master, adding `g_size_checked_mul()` to the affected functions.

## Disclosure

- **Vendor:** GNOME / GIMP maintainers. Reported via GitLab issue
 [#16894](https://gitlab.gnome.org/GNOME/gimp/-/issues/16894).
- **CVE:** CVE-2026-115790 assigned by Red Hat CNA.
- **Public:** this advisory.

## Timeline

- `2026-10-21` — vulnerability reported to GNOME via GitLab issue #16894.
- `2026-10-26` — fix committed by Alx Sa (commit `f4a53574`).
- `2026-10-26` — CVE-2026-115790 assigned by Red Hat.
- `2026-12-05` — advisory added to ojaneri/security-advisories.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).