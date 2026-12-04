# libvgm: multiple memory safety vulnerabilities in VGM file parser

| | |
|---|---|
| **Project** | libvgm — Video Game Music file player library |
| **Component** | `vgmtest.c` — VGM parser, PCM bank handler, command dispatcher |
| **Affected** | All versions. Audited at `github.com/ValleyBell/libvgm` HEAD. |
| **Type** | CWE-190: Integer Overflow → CWE-122: Heap Buffer Overflow; CWE-125: OOB Read |
| **Severity** | High — CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = `7.8` |
| **Status** | Disclosed |

## Summary

The VGM file parser in libvgm contains multiple memory safety vulnerabilities:
an integer overflow in the initial file-size calculation causes a heap buffer
overflow, an unbounded PCM bank position allows arbitrary heap reads, and an
integer overflow in the PCM bank accumulator causes a second heap overflow via
`realloc`. All are reachable by opening a crafted `.vgm` file.

## Affected code

### Finding 1: EOF offset integer overflow

`vgmtest.c:228-232`:

```c
gzread(hFile, tempData, 0x08);
if (! memcmp(&tempData[0], "Vgm ", 4))
{
    VGMLen = 0x04 + tempData[0];           /* integer overflow */
    VGMData = (UINT8*)malloc(VGMLen);
    memcpy(&VGMData[0x00], tempData, 0x08);
    gzread(hFile, &VGMData[0x08], VGMLen - 0x08);
```

### Finding 2: PCM bank OOB read

`vgmtest.c:1268-1273`:

```c
else if (cmd >= 0x80 && cmd <= 0x8F)
{
    UINT8 data = PCMBank[0x00].data[ym2612_pcmBnkPos];   /* no bounds check */
    /* ... */
    ym2612_pcmBnkPos ++;
```

`vgmtest.c:1311` (position set by command 0xE0):

```c
case 0xE0:
    ym2612_pcmBnkPos = (data[0x01]) | (data[0x02] << 8) |
                       (data[0x03] << 16) | (data[0x04] << 24);
```

### Finding 3: PCM bank realloc overflow

`vgmtest.c:1283-1320`:

```c
pcmBnk->data = (UINT8*)realloc(pcmBnk->data, pcmBnk->dataSize + dataLen);
memcpy(&pcmBnk->data[pcmBnk->dataSize], dataPtr, dataLen);
pcmBnk->dataSize += dataLen;
```

## Details

### Finding 1 — EOF offset overflow

`tempData[0]` is a `UINT32` read from the VGM header's EOF-offset field at
offset 0x04. The expression `0x04 + tempData[0]` overflows when
`tempData[0] >= 0xFFFFFFFC`, wrapping `VGMLen` to a value between 0 and 3.
`malloc(VGMLen)` allocates a tiny buffer; `gzread` then reads
`VGMLen - 0x08` bytes, which also underflows to a huge value, writing far
past the allocation.

### Finding 2 — PCM bank OOB read

Command 0xE0 sets `ym2612_pcmBnkPos` to an attacker-controlled 32-bit value
with no bounds check against `PCMBank[0x00].dataSize`. Commands 0x80–0x8F
then read `PCMBank[0x00].data[ym2612_pcmBnkPos]` and increment the position,
allowing sequential exfiltration of heap memory beyond the PCM bank buffer.

### Finding 3 — PCM bank realloc overflow

Multiple 0x67 data-block commands can target the same PCM bank. The
accumulator `pcmBnk->dataSize + dataLen` is `UINT32` arithmetic; when both
values are large, the sum wraps to a small value. `realloc` allocates the
wrapped size; `memcpy` then writes `dataLen` bytes into the undersized buffer.

## Impact

Heap buffer overflow (write) and heap over-read when loading or playing a
crafted VGM file. Any application using libvgm — retro-gaming emulators,
music players, conversion tools — is affected. No authentication or special
configuration is required.

## Proof of concept

Crafted VGM files demonstrating each finding were generated and confirmed via
static analysis of the overflow arithmetic. Crafted samples available on
request; not published inline.

## Suggested fix

```c
/* Finding 1: validate EOF offset */
if (tempData[0] > 0x10000000 || tempData[0] < 0x08)
    return;
VGMLen = 0x04 + tempData[0];

/* Finding 2: bounds-check PCM position */
if (ym2612_pcmBnkPos >= PCMBank[0x00].dataSize)
    return 0x01;   /* skip read */

/* Finding 3: overflow-safe accumulation */
if (dataLen > SIZE_MAX - pcmBnk->dataSize)
    return;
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
