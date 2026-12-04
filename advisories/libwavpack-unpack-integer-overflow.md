# WavPack: integer overflows in multichannel unpacking buffer allocation

| | |
|---|---|
| **Project** | WavPack (libwavpack) — lossless audio compression library |
| **Component** | `src/unpack_utils.c` — multichannel sample unpacking |
| **Affected** | WavPack 5.7.0 and earlier. Audited at `github.com/dbry/WavPack` HEAD. |
| **Type** | CWE-190: Integer Overflow or Wraparound → CWE-122: Heap-based Buffer Overflow |
| **Severity** | High — CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = `7.8` |
| **Status** | Disclosed |

## Summary

Integer overflows in the multichannel sample unpacking path of WavPack allow
a crafted `.wv` file to trigger undersized buffer allocations. The subsequent
unpack and memset operations write beyond the allocated bounds. These are
distinct from CVE-2026-53705, which covers integer overflow in the GStreamer
`wavpackdec` element, not in libwavpack itself.

## Affected code

### Finding 1: Multichannel temp buffer — `unpack_utils.c:261`

```c
if (!wpc->reduced_channels && !(wps->wphdr.flags & FINAL_BLOCK)) {
    int32_t *temp_buffer = (int32_t *)calloc(1, samples_to_unpack * 8);
```

### Finding 2: Output buffer zeroing — `unpack_utils.c:114`

```c
memset(buffer, 0,
    (wpc->reduced_channels ? wpc->reduced_channels : num_channels)
    * samples * sizeof(int32_t));
```

## Details

### Finding 1

`samples_to_unpack` is derived from `GET_BLOCK_INDEX(wps->wphdr) +
wps->wphdr.block_samples - wps->sample_index`. Both `block_samples` and
`block_index` come from the WavPack block header and are attacker-controlled.
The multiplication `samples_to_unpack * 8` overflows `uint32_t` when
`samples_to_unpack > 536,870,911`. `calloc(1, wrapped_size)` allocates a
small buffer; `unpack_samples_interleave()` then writes the full sample count
past the allocation boundary.

### Finding 2

The three-way multiplication `num_channels * samples * sizeof(int32_t)` can
overflow when `num_channels * samples > 1,073,741,823`. `num_channels` is
parsed from metadata in `read_channel_info()` and validated only against
`max_streams * 2`, allowing values up to 512. Combined with a large `samples`
parameter, the memset writes fewer zeros than expected, leaving uninitialized
data, or (when the product wraps to exceed the actual allocation) writing past
the buffer.

## Impact

Heap buffer overflow or uninitialized data exposure via a crafted WavPack
file. Any application using libwavpack to decode untrusted audio is affected.
WavPack is used by media players, audio editors, and format conversion tools.

## Proof of concept

A crafted WavPack file with `block_samples` near UINT32_MAX/8 and
multi-channel metadata triggers the overflow in Finding 1. Confirmed through
arithmetic analysis and data-flow tracing from header fields to allocation
sites. Crafted samples available on request; not published inline.

## Suggested fix

Add overflow checks before every computed allocation:

```c
/* Finding 1 */
if (samples_to_unpack > SIZE_MAX / 8) {
    strcpy(wpc->error_message, "block size too large!");
    return 0;
}

/* Finding 2 */
size_t chan = wpc->reduced_channels ? wpc->reduced_channels : num_channels;
if (chan > SIZE_MAX / sizeof(int32_t) / samples) {
    strcpy(wpc->error_message, "channel count too large!");
    return 0;
}
```

## Disclosure

- **Vendor:** not yet contacted. David Bryant is the maintainer.
- **Public:** this advisory.
- **CVE:** not yet requested. Note: CVE-2026-53705 covers a related but
  distinct issue in the GStreamer wavpackdec element.

## Timeline

- `2026-11-04` — source audit; vulnerabilities identified.
- `2026-12-04` — public advisory.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
