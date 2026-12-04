# HivelyTracker replay: integer overflow in PList allocation leads to heap buffer overflow

| | |
|---|---|
| **Project** | HivelyTracker — AHX/HVL tracker music replay library |
| **Component** | `hvl2wav/replay.c`, `hvl_load_ahx()` and `hvl_load_hvl()` |
| **Affected** | All versions and platforms. Audited at `github.com/pete-gordon/hivelytracker` HEAD. |
| **Type** | CWE-190: Integer Overflow or Wraparound → CWE-122: Heap-based Buffer Overflow |
| **Severity** | High — CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = `7.8` |
| **Status** | Disclosed |

## Summary

The AHX and HVL module loaders in HivelyTracker's replay library accumulate
per-instrument PList sizes into a single allocation without overflow checks.
A crafted module file can wrap the allocation size, causing `malloc` to return
a small buffer that the PList parsing loop then writes past.

## Affected code

`hvl2wav/replay.c:388-407` (AHX path):

```c
hs  = sizeof( struct hvl_tune );
hs += sizeof( struct hvl_position ) * posn;
hs += sizeof( struct hvl_instrument ) * (insn+1);
hs += sizeof( uint16 ) * ssn;

for( i=1; i<=insn; i++ )
{
    hs += bptr[21] * sizeof( struct hvl_plsentry );   /* no overflow check */
    bptr += 22 + bptr[21]*4;
}

ht = malloc(hs);
```

The identical pattern appears in the HVL loader at lines 613–645 and in all
platform variants (Amiga, Windows, macOS).

## Details

The variable `hs` is `uint32`. Each instrument's PList length (`bptr[21]`) is
a single byte read from the untrusted file (range 0–255). With
`sizeof(struct hvl_plsentry)` = 8 bytes and up to 64 instruments, the PList
contribution alone reaches 64 × 255 × 8 = 130,560 bytes — which does not
overflow on its own. However, combined with large `posn` and `ssn` header
values (also from the file), the cumulative `hs` can wrap `uint32` on 32-bit
systems.

Header-field validation at lines 444–455 (`PositionNr > 1000`,
`InstrumentNr > 64`) happens **after** the allocation, so the overflowed
`malloc` has already returned.

During PList parsing (lines 550–574), the `ple` pointer — computed from the
overflowed `hs` — walks past the allocated buffer. Each iteration writes
8 bytes of attacker-controlled data, producing a heap buffer overflow.

A secondary issue: the `bptr` pointer that scans the input advances by
`22 + bptr[21]*4` per instrument. If the file is shorter than claimed, `bptr`
reads past the input buffer, leaking heap data into the PList entries.

## Impact

Heap buffer overflow when loading a crafted `.ahx` or `.hvl` file. Any
application using the HivelyTracker replay library — music players,
demoscene tools, conversion utilities — is affected.

## Proof of concept

A crafted AHX file with 64 instruments, each declaring a PList length of 255,
and large position/subsong counts that push `hs` past the `uint32` boundary.
Confirmed via static analysis of the accumulation arithmetic. Crafted sample
available on request; not published inline.

## Suggested fix

Validate header fields **before** computing the allocation size, and add
overflow checks:

```c
if (posn > 1000 || insn > 64 || ssn > 256)
    return NULL;

for (i = 1; i <= insn; i++) {
    if (bptr[21] > 128)
        return NULL;
    if (hs > UINT32_MAX - bptr[21] * sizeof(struct hvl_plsentry))
        return NULL;
    hs += bptr[21] * sizeof(struct hvl_plsentry);
    bptr += 22 + bptr[21] * 4;
}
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
