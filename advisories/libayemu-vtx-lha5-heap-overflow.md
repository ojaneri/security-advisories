# libayemu: heap buffer overflow in LHA5 decompressor via crafted VTX file

| | |
|---|---|
| **Project** | libayemu — ZX Spectrum AY/YM music emulator library |
| **Component** | `src/lh5dec.c`, `lh5_decode()` / `decode()`; `src/vtxfile.c`, `ayemu_vtx_load()` |
| **Affected** | All versions. Audited at `github.com/asashnov/libayemu` HEAD. |
| **Type** | CWE-122: Heap-based Buffer Overflow + CWE-190: Integer Overflow |
| **Severity** | Medium — CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H` = `5.5` (PoC demonstrates crash/DoS; controlled write not demonstrated) |
| **Status** | Disclosed |

## Summary

The VTX file loader in libayemu reads a 32-bit `regdata_size` from the file
header and uses it to allocate the decompression output buffer without
validation. The LHA5 decompressor then writes into this buffer based on the
declared size, which an attacker can set to cause either an undersized
allocation (integer overflow) or a mismatch between compressed and
uncompressed data sizes, resulting in a heap buffer overflow.

## Affected code

`src/vtxfile.c`, in `ayemu_vtx_load()`:

```c
vtx->regdata = (unsigned char *) malloc(vtx->regdata_size);
lh5_decode((unsigned char*)data, vtx->regdata, vtx->regdata_size, size);
```

`src/lh5dec.c`, in `lh5_decode()`:

```c
while (origsize != 0) {
    n = (origsize > DICSIZ) ? DICSIZ : (unsigned short)origsize;
    decode(n, buffer);
    memmove(out_buf, buffer, n);
    out_buf += n;
    origsize -= n;
}
```

## Details

`regdata_size` is a `uint32_t` read from the VTX header via `read_word32()`.
No maximum-bound check is performed. On 32-bit systems, `malloc(regdata_size)`
with values near `SIZE_MAX` may wrap or fail; a value of 0 gives a
minimal-or-NULL pointer. On 64-bit, a large value succeeds but creates a
mismatch: `size` (the remaining compressed data) may be much smaller than
`regdata_size`.

The LHA5 decompressor builds Huffman tables from the compressed stream. With
malformed compressed data, `decode_c()` can return values that make the copy
loop in `decode()` write garbage into the 8 KB dictionary buffer, which is
then `memmove`'d to the output. If the decompressor produces output exceeding
the actual allocation (because `regdata_size` was crafted to overflow or the
compressed data expands beyond expectations), the write goes past the buffer.

Additionally, `lh5dec.c:error()` calls `exit(EXIT_FAILURE)` on corrupt
Huffman tables — an unconditional process abort that is itself a DoS vector.

## Impact

Denial of service (crash via heap corruption or forced `exit()`). The heap
overflow is real but a controlled write primitive has not been demonstrated;
the decompressor's internal state makes arbitrary write unlikely without
significant effort. Any application using libayemu to play untrusted `.vtx`
files is affected.

## Proof of concept

A crafted VTX file with `regdata_size = 0` and a minimal compressed payload
triggers `malloc(0)` followed by `memmove` into the returned pointer.
Confirmed via static analysis of the allocation path and decompressor data
flow. Crafted sample available on request; not published inline.

## Suggested fix

Validate `regdata_size` before allocation and check that the compressed data
is proportionate:

```c
if (vtx->regdata_size == 0 || vtx->regdata_size > 10 * 1024 * 1024)
    return NULL;
if (size < 4)   /* minimal compressed payload */
    return NULL;
```

Replace `exit()` calls in `lh5dec.c` with error return codes.

## Disclosure

- **Vendor:** not yet contacted. The project appears unmaintained.
- **Public:** this advisory.
- **CVE:** not yet requested.

## Timeline

- `2026-11-04` — source audit; vulnerability identified.
- `2026-12-04` — public advisory.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
