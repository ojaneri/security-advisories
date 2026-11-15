# libdca: out-of-bounds read in the bitstream reader

| | |
|---|---|
| **Project** | libdca — VideoLAN's DTS Coherent Acoustics decoder |
| **Component** | `libdca/bitstream.c`, `bitstream_fill_current()` |
| **Affected** | All versions. Upstream is unmaintained (dropped from VLC 4.0). Audited at `code.videolan.org/videolan/libdca` HEAD `95c4bd8`. |
| **Type** | CWE-125: Out-of-bounds Read |
| **Severity** | Medium — CVSS 3.1 `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H` = 6.5 (DoS; the PoC demonstrates a crash) |
| **Status** | Reported; public disclosure pending |

## Summary

The bitstream reader has no notion of where its input buffer ends. A crafted DTS
frame whose internal fields demand more bits than the frame contains makes the
reader walk past the end of the input buffer.

## Affected code

`libdca/bitstream.c`:

```c
static inline void bitstream_fill_current (dca_state_t * state)
{
    uint32_t tmp;
    tmp = *(state->buffer_start++);     /* no end-of-buffer check */
    ...
}
```

The decoder state (`libdca/dca_internal.h`) has only `buffer_start` — there is no
`buffer_end` field at all, and the `BUFFER_SIZE` macro in `bitstream.c` is defined
but unused.

## Details

`bitstream_fill_current()` reads a 32-bit word and advances `buffer_start` with no
guard; `dca_bitstream_get_bh()` calls it once or twice per read. Because the state
carries no end pointer, the reader trusts the frame to be well-formed. A frame
whose header fields (`prim_channels`, `subband_activity`, `vq_start_subband`,
subframe/subsubframe counts) ask for more bits than the frame actually holds drives
`buffer_start` past the end of the input buffer.

Observed call path: `dca_subframe_header()` issues a `bitstream_get(state, 12)` for
a prediction-VQ subband (`parse.c:494`), which reaches `bitstream_fill_current()`
past the end of the frame buffer.

## Impact

Out-of-bounds heap read. It crashes the decoder when it runs off the mapping
(denial of service) and can otherwise read adjacent heap memory into decoder state.
Reachability past the allocation depends on the caller sizing the input buffer to
the frame length (the common case), which the proof of concept does. Read-only; no
memory corruption.

## Proof of concept

A 96-byte crafted DTS frame, decoded through the standard
`dca_syncinfo` / `dca_frame` / `dca_block` path, reads past the 96-byte frame
buffer. AddressSanitizer reports:

```
ERROR: AddressSanitizer: heap-buffer-overflow READ of size 4
    #0 bitstream_fill_current libdca/bitstream.c:55
    #1 dca_bitstream_get_bh  libdca/bitstream.c:95
    #2 bitstream_get         libdca/bitstream.h:69
    #3 dca_subframe_header   libdca/parse.c:494
    #4 dca_block             libdca/parse.c:1083
0x... is located 0 bytes after 96-byte region
```

Crafted sample and full trace available on request; not published inline.

## Suggested fix

Track the end of the input buffer in `dca_state_t` and stop (return an error)
before reading past it in `bitstream_fill_current()`:

```c
/* dca_bitstream_init: */
state->buffer_end = (uint32_t *)(buf_aligned + buf_len);

/* bitstream_fill_current: */
if (state->buffer_start >= state->buffer_end) { state->overrun = 1; return; }
tmp = *(state->buffer_start++);
```

and have the frame/subframe parsers treat the overrun flag as a malformed frame.

## Disclosure

- **Vendor:** VideoLAN. They confirmed libdca is abandoned and was removed from
  VLC 4.0; they asked that the CVE records be kept for downstream distributions.
- **Public:** planned as a follow-up to the oss-security libdca thread
  (https://www.openwall.com/lists/oss-security/2026/11/14/16).
- **CVE:** requested via MITRE CNA-LR, pending assignment.

## Timeline

- `2026-10-29` — source audit.
- `2026-11-03` — CVE request filed with MITRE CNA-LR; proof of concept built.
- `2026-11-14` — re-verified against HEAD `95c4bd8`; ASAN reproduction re-run.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
