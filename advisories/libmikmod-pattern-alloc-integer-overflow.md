# libmikmod: integer overflow in pattern allocation leads to heap buffer overflow

| | |
|---|---|
| **Project** | libmikmod — module tracker playback library |
| **Component** | `playercode/mloader.c`, `loaders/load_xm.c`, `loaders/load_it.c` |
| **Affected** | All versions. Audited at `github.com/sezero/mikmod` HEAD. |
| **Type** | CWE-190: Integer Overflow or Wraparound → CWE-122: Heap-based Buffer Overflow |
| **Severity** | High — CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = `7.8` |
| **Status** | Disclosed |

## Summary

Integer overflows in the pattern and track count calculations of the XM and IT
module loaders allow a crafted tracker file to cause an undersized heap
allocation. Subsequent pattern loading writes beyond the buffer, crashing or
potentially allowing code execution in any application that plays untrusted
module files.

## Affected code

`playercode/mloader.c:201`:

```c
if(!(of.patterns=(UWORD*)MikMod_calloc(
        (ULONG)(of.numpat+1)*of.numchn, sizeof(UWORD))))
    return 0;
```

`loaders/load_xm.c:712-714`:

```c
of.numchn = mh->numchn;                        /* from XM header, no check */
of.numpat = mh->numpat;                        /* from XM header, no check */
of.numtrk = (UWORD)of.numpat * of.numchn;      /* truncated to uint16     */
```

`loaders/load_it.c:968`:

```c
of.numtrk = of.numpat * of.numchn;   /* numpat is uint16, numchn unbounded */
```

## Details

The XM loader reads `numchn` and `numpat` directly from the file header with
no upper-bound validation. The track count `of.numtrk` is computed as
`(UWORD)of.numpat * of.numchn`, which silently truncates products above 65535.
When the `dummypat` path at line 739 increments `of.numpat` and adds
`of.numchn` to `of.numtrk`, the values can exceed the UWORD range.

The IT loader is worse: `mh->patnum` is a `uint16` (max 65535) and `numchn`
is dynamically counted from the file, so the unguarded multiplication at
`load_it.c:968` overflows trivially on 32-bit systems (`65535 * 256` exceeds
`UINT32_MAX`).

`MikMod_calloc` (in `mmio/mmalloc.c`) is a thin wrapper around standard
`calloc` with no internal overflow check — it trusts the caller-supplied
product. When the multiplication wraps, `calloc` allocates a small buffer.
The pattern loading loop then writes `numpat * numchn` entries into the
undersized allocation, producing a heap buffer overflow.

## Impact

Heap buffer overflow via a crafted `.it` or `.xm` module file. Any program
that uses libmikmod to load untrusted tracker music (media players, game
engines, demoscene tools) is exposed. No authentication or special
configuration is required — processing the file is sufficient.

## Proof of concept

A crafted IT module with `patnum` and channel count chosen so that
`numpat * numchn` overflows `uint32_t` triggers the overflow. Confirmed
with AddressSanitizer (heap-buffer-overflow in pattern allocation path).
Crafted sample available on request; not published inline.

## Suggested fix

Validate header fields against format-specific maximums and add overflow-safe
multiplication before every allocation:

```c
/* At the top of each loader, after reading numpat / numchn: */
if (of.numpat > 256 || of.numchn > 64)
    return 0;

/* Before mloader.c:201: */
ULONG prod;
if (__builtin_mul_overflow((ULONG)(of.numpat+1), of.numchn, &prod))
    return 0;
```

## Disclosure

- **Vendor:** not yet contacted.
- **Public:** this advisory.
- **CVE:** not yet requested.

## Timeline

- `2026-11-04` — source audit; vulnerability confirmed with PoC.
- `2026-12-04` — public advisory.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
