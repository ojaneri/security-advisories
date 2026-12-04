# libcdio: integer overflows in ISO 9660 and UDF directory buffer allocation

| | |
|---|---|
| **Project** | GNU libcdio — CD input and control library |
| **Component** | `lib/iso9660/iso9660_fs.c`, `lib/udf/udf_fs.c`, `lib/driver/image/nrg.c` |
| **Affected** | All versions. Audited at https://github.com/rocky/libcdio HEAD. |
| **Type** | CWE-190: Integer Overflow or Wraparound → CWE-122: Heap-based Buffer Overflow |
| **Severity** | High — CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = `7.8` |
| **Status** | Reported |

## Summary

Integer overflows in the ISO 9660 and UDF directory-reading paths of libcdio
allow a crafted disc image to cause an undersized heap allocation followed by a
large sector read, resulting in a heap buffer overflow. A secondary out-of-bounds
read exists in the NRG footer parser.

## Affected code

### ISO 9660: `iso9660_fs.c`

Five call sites share the same vulnerable pattern. Example at line 1035:

```c
p_stat->secsize = _cdio_len2blocks(p_stat->size, ISO_BLOCKSIZE); // ceil(size/2048)

_dirbuf = calloc(1, _root->secsize * ISO_BLOCKSIZE);  // uint32 * uint16, no overflow check
// ...
cdio_read_data_sectors(p_cdio, _dirbuf, _root->lsn, ISO_BLOCKSIZE, _root->secsize);
```

Identical at lines 1127, 1377, 1441, and 1739.

### UDF: `udf_fs.c:714-718`

```c
uint32_t i_sectors =
  (p_udf_dirent->i_loc_end - p_udf_dirent->i_loc + 1);
uint32_t size = UDF_BLOCKSIZE * i_sectors;   // 2048 * i_sectors, uint32 arithmetic

if (!p_udf_dirent->sector)
  p_udf_dirent->sector = (uint8_t*) malloc(size);
```

### NRG footer: `nrg.c:225-226`

```c
while (pos < size - footer_start) {
  _chunk_t *chunk = (void *) (footer_buf + pos);  // no check that 8 bytes remain
  // ...
  pos += UINT32_FROM_BE(chunk->len);               // attacker-controlled advance
}
```

## Details

### ISO 9660 (Finding 1)

`p_stat->size` is a `uint32_t` read from the ISO 9660 directory record via
`from_733()`. `_cdio_len2blocks()` computes `ceil(size / 2048)`, returning up
to `0x200000` for `size = 0xFFFFFFFF`. The multiplication
`secsize * ISO_BLOCKSIZE` is performed in 32-bit arithmetic; when the product
exceeds `UINT32_MAX` (or `SIZE_MAX` on 32-bit platforms), it wraps to a small
value. `calloc` allocates a buffer of that small size. The subsequent
`cdio_read_data_sectors()` call reads `secsize` full sectors into the
undersized buffer, overflowing the heap.

All five call sites — in `_fs_stat_traverse`, `_fs_iso_stat_traverse`,
`iso9660_ifs_readdir_ext`, `iso9660_ifs_readdir`, and `iso9660_find_lsn` —
use the same unguarded multiplication.

### UDF (Finding 2)

`i_loc` and `i_loc_end` are `uint32_t` values derived from UDF allocation
descriptors. If `i_loc_end < i_loc` in a malformed image, the subtraction
wraps to a huge value near `UINT32_MAX`. The product
`UDF_BLOCKSIZE * i_sectors` then overflows `uint32_t`, and `malloc` receives
the truncated size. `udf_read_sectors()` reads the original `i_sectors`
count into the undersized buffer.

### NRG footer (Finding 3, lower severity)

The NRG footer parser casts `footer_buf + pos` to `_chunk_t *` without
verifying that at least 8 bytes remain. A chunk whose declared `len`
exceeds the remaining footer data causes the next iteration to read beyond
the allocated buffer. The `cdio_assert` size cap at line 214 limits the
footer to 4096 bytes but may be compiled out in release builds.

## Impact

Heap buffer overflow (ISO 9660 and UDF paths) or heap over-read (NRG path)
when opening a crafted disc image. Any application that uses libcdio to list
directories or stat entries in an untrusted ISO/UDF/NRG image is affected.
No authentication or special configuration is required beyond opening the
image file.

## Proof of concept

Crafted ISO 9660 and UDF images with directory-entry size fields set to values
that cause the `secsize * ISO_BLOCKSIZE` or `UDF_BLOCKSIZE * i_sectors`
product to wrap. Confirmed via static analysis of the multiplication
arithmetic and data-flow tracing from untrusted header fields to the
allocation sites. Crafted samples available on request; not published inline.

## Suggested fix

Add overflow checks before each allocation:

```c
/* ISO 9660 — before each calloc(1, secsize * ISO_BLOCKSIZE) */
if (secsize > SIZE_MAX / ISO_BLOCKSIZE)
    return NULL;

/* UDF — before malloc(UDF_BLOCKSIZE * i_sectors) */
if (i_loc_end < i_loc)
    return NULL;
if (i_sectors > SIZE_MAX / UDF_BLOCKSIZE)
    return NULL;

/* NRG — before chunk access */
if (pos + sizeof(_chunk_t) > size - footer_start)
    break;
if (pos + 8 + UINT32_FROM_BE(chunk->len) > size - footer_start)
    break;
```

## Disclosure

- **Vendor:** not yet contacted.
- **Public:** this advisory.
- **CVE:** not yet requested.

## Timeline

- `2026-11-04` — source audit; vulnerabilities identified.
- `2026-12-04` — public advisory.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
