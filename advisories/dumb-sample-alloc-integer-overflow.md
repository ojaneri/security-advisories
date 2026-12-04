# dumb: integer overflow in sample data allocation leads to heap buffer overflow

| | |
|---|---|
| **Project** | dumb — IT/XM/S3M/MOD module tracker playback library (kode54 fork) |
| **Component** | `src/it/itread.c`, `src/it/readxm.c`, `src/it/reads3m.c` — sample data loading |
| **Affected** | All versions. Upstream appears unmaintained. Audited at `github.com/kode54/dumb` HEAD. |
| **Type** | CWE-190: Integer Overflow or Wraparound → CWE-122: Heap-based Buffer Overflow |
| **Severity** | High — CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = `7.8` |
| **Status** | Disclosed |

## Summary

Integer overflows in the sample data allocation paths of the IT, XM, and S3M
loaders in dumb allow a crafted module file to trigger a small `malloc` followed
by a large write, corrupting the heap and crashing any application that loads
untrusted tracker music files.

## Affected code

`src/it/itread.c:643-647`:

```c
long datasize = sample->length;
if (sample->flags & IT_SAMPLE_STEREO)
    datasize <<= 1;

sample->data = malloc(datasize * (sample->flags & IT_SAMPLE_16BIT ? 2 : 1));
```

The same pattern appears in `readxm.c:731-733`:

```c
datasize = sample->length * n_channels;
sample->data = malloc(datasize * (sample->flags & IT_SAMPLE_16BIT ? 2 : 1));
```

And in `reads3m.c:150-154` with the identical `malloc(datasize * factor)`
construct.

## Details

`sample->length` is read from the file header as a 32-bit value
(`dumbfile_igetl`). The only validation is a check that it is positive — there
is no upper-bound check and no cross-validation against the remaining file size.

For a stereo 16-bit sample the effective multiplier is 4: the stereo flag doubles
`datasize`, then the 16-bit flag doubles it again at `malloc` time. With
`sample->length = 0x40000001` (about 1 billion), the product
`0x40000001 * 4 = 0x100000004` wraps to 4 on a 32-bit `long`. `malloc(4)`
succeeds, and the subsequent sample-reading loop writes ~4 GB into a 4-byte
buffer.

On 64-bit systems where `long` is 64 bits the wrap occurs at higher values, but
the overflow is still reachable because `sample->length` has no ceiling and the
multiplication is unguarded.

All three format loaders (IT, XM, S3M) share the same vulnerable allocation
pattern. The MOD loader is not affected because its format constraints bound
sample sizes.

## Impact

Heap buffer overflow via a crafted tracker module file. The write is large and
uncontrolled, so practical exploitation is a crash (denial of service). Any
program that uses dumb to play or preview untrusted `.it`, `.xm`, or `.s3m`
files is affected — this includes media players, game engines, and music
conversion tools that link against the library.

## Proof of concept

A crafted IT file with `sample->length` near `ULONG_MAX/4` and both the stereo
and 16-bit flags set triggers the overflow. Confirmed with AddressSanitizer
(heap-buffer-overflow in the sample data read loop). Crafted sample available on
request; not published inline.

## Suggested fix

Validate `sample->length` against a reasonable upper bound before the
multiplication, and use overflow-safe arithmetic:

```c
if (sample->length > 0x10000000)   /* 256 MB ceiling */
    return -1;
if (datasize > SIZE_MAX / 4)       /* catch stereo+16-bit wrap */
    return -1;
```

## Disclosure

- **Vendor:** not yet contacted. The kode54/dumb repository on GitHub shows no
  recent activity; the project appears unmaintained.
- **Public:** this advisory.
- **CVE:** not yet requested.

## Timeline

- `2026-11-04` — source audit; vulnerability confirmed with AddressSanitizer.
- `2026-12-04` — public advisory.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
