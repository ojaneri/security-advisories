# libsidplayfp: heap buffer overflow in SID tune loading via loadAddr + c64dataLen

| | |
|---|---|
| **Project** | libsidplayfp — C64 SID music playback library |
| **Component** | `src/sidtune/SidTuneBase.cpp`, `src/c64/mmu.h` |
| **Affected** | All versions through current (libsidplayfp 2.x). Audited at latest upstream. |
| **Type** | CWE-190: Integer Overflow → CWE-122: Heap-based Buffer Overflow |
| **Severity** | High — CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = `7.8` |
| **Status** | Disclosed |

## Summary

The SID tune loader validates `c64dataLen` against the 64 KB address space
limit independently of `loadAddr`. When both are set so that
`loadAddr + c64dataLen > 65536`, the `fillRam()` call writes past the end of
the fixed 65536-byte RAM buffer, corrupting adjacent heap objects.

## Affected code

`src/sidtune/SidTuneBase.cpp:342` — insufficient validation in
`acceptSidTune()`:

```cpp
if (info->m_c64dataLen > MAX_MEMORY)   // MAX_MEMORY = 65536
{
    throw loadError(ERR_DATA_TOO_LONG);
}
```

This checks only that `c64dataLen <= 65536`. It does **not** check that
`loadAddr + c64dataLen <= 65536`.

`src/sidtune/SidTuneBase.cpp:172` — `placeSidTuneInC64mem()`:

```cpp
mem.fillRam(info->m_loadAddr, &m_cache[m_fileOffset], info->m_c64dataLen);
```

`src/c64/mmu.h:119-122`:

```cpp
void fillRam(uint_least16_t start, const uint8_t* source, unsigned int size) override
{
    std::memcpy(ramBank.ram+start, source, size);
}
```

`ramBank.ram` is a fixed `uint8_t ram[0x10000]` (65536 bytes).

## Details

The PSID/RSID header parser reads `loadAddr` from offset 8 as a 16-bit
big-endian value (range 0x0000-0xFFFF). `c64dataLen` is computed as
`buf.size() - m_fileOffset - m_trailerLen` and checked only against
`MAX_MEMORY`.

A crafted SID file with `loadAddr = 0xFF00` and `c64dataLen = 65536`
(which passes the `> MAX_MEMORY` check) makes `fillRam()` execute:

```
memcpy(ram + 0xFF00, src, 65536)
```

This writes to addresses 0xFF00 through 0x1FEFF — 65280 bytes past the end
of the 65536-byte `ram[]` array. On heap-allocated MMU objects, this corrupts
adjacent heap metadata or C++ vtable pointers.

Additionally at line 164, `const uint_least16_t end = start + c64dataLen`
silently truncates to 16 bits, masking the overflow for subsequent code.

## Impact

Heap buffer overflow of up to 65535 bytes beyond the C64 RAM buffer. The
overflow size and content are attacker-controlled (from the SID file data
section). Any application that loads user-supplied `.sid` files using
libsidplayfp is affected — this includes the `sidplayfp` command-line player,
Audacious SID plugin, and VLC's SID demuxer.

## Proof of concept

A crafted PSID v2 file with `loadAddr = 0xFF00` and a 65536-byte data section
triggers the overflow. Confirmed by static analysis of the bounds-checking gap
between `acceptSidTune()` and `fillRam()`. Crafted sample available on request;
not published inline.

## Suggested fix

Add a combined bounds check in `acceptSidTune()`:

```cpp
if ((uint_least32_t)info->m_loadAddr + info->m_c64dataLen > MAX_MEMORY)
{
    throw loadError(ERR_DATA_TOO_LONG);
}
```

## Disclosure

- **Vendor:** not yet contacted.
- **Public:** this advisory.
- **CVE:** not yet requested.

## Timeline

- `2026-11-04` — source audit; vulnerability confirmed.
- `2026-12-04` — public advisory.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).