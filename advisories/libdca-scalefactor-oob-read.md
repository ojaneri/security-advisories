# libdca: out-of-bounds read in scale-factor parsing

| | |
|---|---|
| **Project** | libdca — VideoLAN's DTS Coherent Acoustics decoder |
| **Component** | `libdca/parse.c`, `dca_subframe_header()` |
| **Affected** | All versions. Upstream is unmaintained (dropped from VLC 4.0). Audited at `code.videolan.org/videolan/libdca` HEAD `95c4bd8`. |
| **Type** | CWE-125: Out-of-bounds Read |
| **Severity** | Medium — CVSS 3.1 `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H` = 6.5 (DoS; the PoC demonstrates a crash) |
| **Status** | Reported; publicly disclosed |

## Summary

A crafted DTS frame makes the scale-factor parser index a 64-entry lookup table
with an attacker-controlled, unbounded accumulator, reading outside the table.

## Affected code

`libdca/parse.c`, in the scale-factor loop of `dca_subframe_header()`:

```c
if (state->scalefactor_huffman[j] == 6)
    scale_table = scale_factor_quant7;   /* 128 entries */
else
    scale_table = scale_factor_quant6;   /* 64 entries, indices 0..63 */

scale_sum = 0;
for (k = 0; k < state->subband_activity[j]; k++) {       /* up to 32 */
    if (k >= state->vq_start_subband[j] || state->bitalloc[j][k] > 0) {
        if (state->scalefactor_huffman[j] < 5)
            scale_sum += InverseQ(state, scales_129[...]);   /* no clamp */
        ...
        state->scale_factor[j][k][0] = scale_table[scale_sum];   /* OOB */
    }
    /* the transition_mode branch accumulates again */
}
```

## Details

For `scalefactor_huffman` modes 0..4, `scale_sum` is a running total of
`InverseQ()` deltas and `scale_table` is `scale_factor_quant6` (64 entries).
Nothing clamps `scale_sum` before it indexes the table.

`InverseQ()` returns the decoded Huffman entry's value, and for mode 0
(`scales_a_129`) that value runs from -64 to +64 — the table literally contains
`{16, 57173, 64}` and `{16, 57172, -64}`. So a single scale-factor delta of +64
makes `scale_sum == 64` and reads `scale_factor_quant6[64]`, one past the end; a
single negative delta gives a negative index. `subband_activity` is up to 32 and
the `transition_mode` branch accumulates a second time, so `scale_sum` can reach a
few thousand either side of the valid range.

The absolute modes are safe: mode 5 reads `bitstream_get(6)` (0..63 into the
64-entry table) and mode 6 reads `bitstream_get(7)` (0..127 into the 128-entry
table). Only the differential modes 0..4 are affected.

## Impact

Out-of-bounds read of an `int`, whose value is then used as an audio scale factor.
A read on an unmapped page crashes the decoder (denial of service); otherwise the
out-of-bounds value leaks into the decoded output. It is a decoder-side parser
bug, so any caller that decodes untrusted DTS data is exposed. No memory
corruption beyond the read.

## Proof of concept

A crafted DTS frame that selects `scalefactor_huffman` mode 0 and encodes a
large positive scale-factor delta triggers the read. Confirmed with
AddressSanitizer and Valgrind (heap-buffer-overflow / invalid read in the
scale-factor path). Crafted sample available on request; not published inline.

## Suggested fix

Bounds-check the index before the table lookup, e.g. reject the frame when
`scale_sum` falls outside `[0, 63]` (or `[0, 127]` for `scale_factor_quant7`):

```c
if (scale_sum < 0 || scale_sum >= table_size)
    return -1;   /* malformed frame */
state->scale_factor[j][k][0] = scale_table[scale_sum];
```

## Disclosure

- **Vendor:** VideoLAN. They confirmed libdca is abandoned and was removed from
  VLC 4.0; they asked that the CVE records be kept for downstream distributions.
- **Public:** oss-security mailing list, 2026-11-14 —
  https://www.openwall.com/lists/oss-security/2026/11/14/16
- **CVE:** requested via MITRE CNA-LR, pending assignment.

## Timeline

- `2026-10-29` — source audit.
- `2026-11-03` — CVE request filed with MITRE CNA-LR.
- `2026-11-14` — re-verified against HEAD `95c4bd8`; publicly disclosed on
  oss-security.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
