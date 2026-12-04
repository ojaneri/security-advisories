# libspeexdsp: integer overflow in multi-channel echo canceller initialization

| | |
|---|---|
| **Project** | SpeexDSP — Xiph.org's audio signal processing library |
| **Component** | `libspeexdsp/mdf.c`, `speex_echo_state_init_mc()` |
| **Affected** | All versions. Audited at `github.com/xiph/speexdsp` HEAD. |
| **Type** | CWE-190: Integer Overflow or Wraparound → CWE-122: Heap-based Buffer Overflow |
| **Severity** | High — CVSS 3.1 `AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = `7.8` |
| **Status** | Reported |

## Summary

The multi-channel echo canceller in SpeexDSP accepts channel-count and
frame-size parameters with no validation. A four-way integer multiplication
in the allocation path overflows on 32-bit, causing `calloc` to allocate a
tiny buffer that the echo processing loop then writes past.

## Affected code

`libspeexdsp/mdf.c`, in `speex_echo_state_init_mc()`:

```c
/* mdf.c:440-456 — allocation block (excerpt) */
st->e = (spx_word16_t*)speex_alloc(C*N*sizeof(spx_word16_t));
st->x = (spx_word16_t*)speex_alloc(K*N*sizeof(spx_word16_t));
/* ... */
st->W = (spx_word32_t*)speex_alloc(C*K*M*N*sizeof(spx_word32_t));        /* line 454 */
st->foreground = (spx_word16_t*)speex_alloc(M*N*C*K*sizeof(spx_word16_t)); /* line 456 */
```

Where `C = nb_mic`, `K = nb_speakers`, `N = 2 * frame_size`,
`M = (filter_length + frame_size - 1) / frame_size`. All four come from API
parameters accepted as plain `int` with zero bounds checking.

## Details

`speex_echo_state_init_mc(frame_size, filter_length, nb_mic, nb_speakers)`
assigns its arguments directly to internal variables and uses them in
multi-operand multiplications throughout the allocation block (lines 440–516).

Line 454 computes `C * K * M * N * sizeof(spx_word32_t)`. With
`nb_mic = 256`, `nb_speakers = 256`, `frame_size = 512`,
`filter_length = 4096`: M = 8, N = 1024, and the product
256 × 256 × 8 × 1024 × 4 = 2,147,483,648, which overflows signed 32-bit
`int` (wraps to a negative value or zero). `speex_alloc` — a thin `calloc`
wrapper — receives the wrapped size and allocates a buffer far too small.

The echo cancellation processing that follows writes `C * K * M * N` elements
into this undersized buffer, producing a heap buffer overflow.

None of the roughly 30 allocation sites in `mdf.c` check the return value of
`speex_alloc` for `NULL`.

Line 516 has the same shape: `K * (PLAYBACK_DELAY + 1) * frame_size *
sizeof(spx_int16_t)`.

## Impact

Heap buffer overflow, potentially leading to code execution. The attack
surface is any application that derives `speex_echo_state_init_mc` parameters
from external input — for example, a VoIP server or WebRTC implementation
that takes channel counts and frame sizes from SDP negotiation. The
single-channel wrapper `speex_echo_state_init()` hard-codes `nb_mic = 1,
nb_speakers = 1` and is not affected.

## Proof of concept

A test program that calls `speex_echo_state_init_mc(512, 4096, 256, 256)`
and feeds any audio into the returned state triggers the overflow. Confirmed
with AddressSanitizer (heap-buffer-overflow in the echo cancellation loop).
Crafted test case available on request; not published inline.

## Suggested fix

Validate parameters at the top of `speex_echo_state_init_mc()` and use
overflow-safe multiplication for every allocation:

```c
if (frame_size <= 0 || frame_size > 32768 ||
    nb_mic <= 0 || nb_mic > 256 ||
    nb_speakers <= 0 || nb_speakers > 256 ||
    filter_length <= 0)
    return NULL;

/* Use __builtin_mul_overflow or division-before-multiplication
   before every speex_alloc call with computed sizes. */
```

## Disclosure

- **Vendor:** Xiph.org / SpeexDSP maintainers. Not yet contacted.
- **Public:** this advisory.
- **CVE:** not yet requested.

## Timeline

- `2026-11-04` — source audit; vulnerability identified.
- `2026-12-04` — public advisory.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
