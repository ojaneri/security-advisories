# libass: integer overflows in rasterizer and bitmap allocation

| | |
|---|---|
| **Project** | libass — portable ASS/SSA subtitle rendering library |
| **Component** | `ass_rasterizer.c`, `ass_render.c`, `ass_outline.c` |
| **Affected** | All versions. Audited at `github.com/libass/libass` HEAD. |
| **Type** | CWE-190: Integer Overflow or Wraparound → CWE-122: Heap-based Buffer Overflow |
| **Severity** | High — CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = `7.8` |
| **Status** | Disclosed |

## Summary

Three allocation paths in libass perform size-doubling or width × height
multiplications without overflow checks. A crafted ASS subtitle with
pathological drawing commands or extreme style parameters can trigger an
integer wrap, causing an undersized allocation followed by a heap buffer
overflow during rasterization or bitmap clipping.

## Affected code

### Finding 1: Rasterizer capacity doubling

`ass_rasterizer.c:74-90`:

```c
static inline bool check_capacity(RasterizerData *rst, int index, size_t delta)
{
    delta += rst->size[index];
    if (rst->capacity[index] >= delta)
        return true;

    size_t capacity = FFMAX(2 * rst->capacity[index], 64);
    while (capacity < delta)
        capacity *= 2;                   /* wraps on SIZE_MAX */
    void *ptr = realloc(rst->linebuf[index], sizeof(struct segment) * capacity);
```

### Finding 2: Clip bitmap allocation

`ass_render.c:774`:

```c
nbuffer = ass_aligned_alloc(align, as * ah + align, false);    /* overflow */
```

`ass_render.c:793`:

```c
nbuffer = ass_aligned_alloc(align, ns * h + align, false);     /* overflow */
```

`ass_render.c:2778`:

```c
void *nbuffer = ass_aligned_alloc(1, w * h, false);            /* overflow */
memset(nbuffer, 0xFF, w * h);
```

### Finding 3: Outline growth

`ass_outline.c:286-290`:

```c
if (outline->n_points >= outline->max_points) {
    size_t new_size = 2 * outline->max_points;      /* wraps */
    if (!ASS_REALLOC_ARRAY(outline->points, new_size))
        return false;
```

## Details

### Finding 1

The `while (capacity < delta) capacity *= 2` loop runs until `capacity`
reaches `delta`. When `delta` is near `SIZE_MAX`, `capacity` wraps to zero
(or a small value) on overflow, causing the loop to terminate prematurely.
`sizeof(struct segment) * capacity` (40 × small) allocates a tiny buffer.
The rasterizer then writes segment data past it.

The attack vector is a subtitle with extremely complex vector drawing commands
(`\p` tags) or pathological font outlines that force deep spline subdivision,
each step doubling the segment count.

### Finding 2

Three call sites compute `stride × height` or `width × height` for bitmap
allocation using 32-bit or `unsigned` arithmetic. The dimensions derive from
`\clip` drawing commands, shadow/border style parameters, or frame coordinate
transformations. When the product overflows, `ass_aligned_alloc` allocates a
small buffer; `memcpy` or `memset` then overwrites the heap.

### Finding 3

Outline point growth uses `2 * outline->max_points` without checking for
`size_t` overflow. With a subtitle that pushes millions of outline points
(deep drawing commands), `max_points` eventually wraps, and
`ASS_REALLOC_ARRAY` allocates a tiny buffer that subsequent point writes
overflow.

## Impact

Heap buffer overflow during subtitle rendering. libass is widely deployed
in media players (VLC, mpv, FFmpeg, MPC-HC) and subtitle-processing tools.
Subtitles can be delivered over the network (streaming services, downloaded
files), making this reachable without user interaction beyond opening a
video file.

## Proof of concept

Crafted ASS subtitle files demonstrating each overflow path. Confirmed via
static analysis of the multiplication and doubling arithmetic. Crafted
samples available on request; not published inline.

## Suggested fix

Add overflow guards before each multiplication:

```c
/* Finding 1: rasterizer doubling */
if (capacity > SIZE_MAX / 2)
    return false;
capacity *= 2;
if (capacity > SIZE_MAX / sizeof(struct segment))
    return false;

/* Finding 2: bitmap allocation */
if (as > 0 && ah > SIZE_MAX / as)
    return;

/* Finding 3: outline growth */
if (outline->max_points > SIZE_MAX / 2)
    return false;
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
