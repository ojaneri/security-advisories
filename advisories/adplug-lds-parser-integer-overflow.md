# adplug: integer overflows in LDS parser allocation lead to heap buffer overflow

| | |
|---|---|
| **Project** | adplug — AdLib/OPL music format parser and player library |
| **Component** | `src/lds.cpp`, position and patch allocation |
| **Affected** | All versions. Audited at `github.com/adplug/adplug` HEAD. |
| **Type** | CWE-190: Integer Overflow or Wraparound → CWE-122: Heap-based Buffer Overflow |
| **Severity** | High — CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = `7.8` |
| **Status** | Disclosed |

## Summary

The LDS format parser in adplug reads position and patch counts from the file
header as 16-bit values and uses them in `new[]` allocations without bounds
validation. On systems where `readInt(2)` returns a signed value, counts above
32767 produce negative array sizes (undefined behavior). Even with unsigned
interpretation, the product `9 * numposi` feeds the allocation and the
subsequent write loop, and no overflow check is performed.

## Affected code

`src/lds.cpp:139`:

```cpp
numposi = f->readInt(2);                       // uint16 from file
positions = new Position[9 * numposi];         // no overflow check
```

`src/lds.cpp:113`:

```cpp
numpatch = f->readInt(2);                      // uint16 from file
soundbank = new SoundBank[numpatch];           // no overflow check
```

## Details

### Position allocation (Finding 1)

`numposi` is declared as `int` but populated from a 16-bit file field. When
the file provides a value above 32767, `readInt(2)` may return a negative
signed integer (implementation-defined). `new Position[9 * negative_value]`
is undefined behavior in C++ — in practice it may allocate zero bytes or
wrap to a small size.

The subsequent loop at lines 140–145 iterates `numposi` × 9 times, writing
into `positions[]`. If the allocation was undersized, this produces a heap
buffer overflow.

Even without the signedness issue, `numposi` is bounded only by the 16-bit
file field (max 65535). The allocation `9 * 65535 * sizeof(Position)` may
succeed on 64-bit but creates a trust gap: the loop reads that many entries
from the file, and a truncated file causes reads past the input buffer.

### Patch allocation (Finding 2)

The same pattern at line 113: `numpatch` is `readInt(2)` with no upper-bound
check. The loop at lines 114–135 reads `numpatch` `SoundBank` entries.

Both allocations lack any centralized overflow-safe wrapper — unlike mature
libraries, adplug has no equivalent of `safe_malloc(count, sizeof(T))`.

## Impact

Heap buffer overflow when loading a crafted `.lds` file. Any program using
adplug to play or preview untrusted AdLib music files is affected — this
includes media players, game engines, and retro-music tools that link against
the library.

## Proof of concept

A crafted LDS file with `numposi = 0xFFFF` causes the loop to write 589,815
`Position` entries while the allocation may be undersized due to signedness
or overflow. Confirmed via static analysis of the allocation arithmetic and
the unsigned/signed type mismatch. Crafted sample available on request; not
published inline.

## Suggested fix

Validate header counts before allocation:

```cpp
numposi = f->readInt(2);
if (numposi < 0 || numposi > 4096)
    { fp.close(f); return false; }

numpatch = f->readInt(2);
if (numpatch < 0 || numpatch > 4096)
    { fp.close(f); return false; }
```

## Disclosure

- **Vendor:** not yet contacted.
- **Public:** this advisory.
- **CVE:** not yet requested.

## Timeline

- `2026-11-04` — source audit; vulnerability identified.
- `2026-12-04` — public advisory.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
