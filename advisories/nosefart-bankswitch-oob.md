# nosefart: out-of-bounds access in NSF bank switching

| | |
|---|---|
| **Project** | nosefart — NES NSF music format player library |
| **Component** | `src/machine/nsf.c`, `nsf_bankswitch()` |
| **Affected** | All versions. Unmaintained (last upstream activity ~2003). Audited at `github.com/straitm/nosefart` HEAD. |
| **Type** | CWE-787: Out-of-bounds Write / CWE-125: Out-of-bounds Read |
| **Severity** | High — CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = `7.8` |
| **Status** | Disclosed |

## Summary

The bank-switching function in nosefart computes a data offset from an
attacker-controlled byte in the NSF file header without bounds validation.
The resulting pointer is installed as a CPU memory page; subsequent NES 6502
emulation reads and writes through it, accessing heap memory far outside the
allocated NSF data buffer.

## Affected code

`src/machine/nsf.c:67-83`:

```c
static void nsf_bankswitch(uint32 address, uint8 value)
{
   int cpu_page;
   int roffset;
   uint8 *offset;

   cpu_page = address & 0x0F;
   roffset = -(cur_nsf->load_addr & 0x0FFF) + ((int)value << 12);
   offset = cur_nsf->data + roffset;

   nes6502_getcontext(cur_nsf->cpu);
   cur_nsf->cpu->mem_page[cpu_page] = offset;
   nes6502_setcontext(cur_nsf->cpu);
}
```

## Details

`value` is a `uint8_t` read from the NSF header's `bankswitch_info[]` array
(offsets 0x70–0x77). During `nsf_inittune()` at line 282, the function is
called as `nsf_bankswitch(0x5FF8 + bank, nsf->bankswitch_info[bank])` for
each of the 8 bank slots.

The offset calculation `((int)value << 12)` produces values up to
`255 << 12 = 0xFF000` (~1 MB). Typical NSF file data is 16–256 KB, so an
attacker setting `value = 0xFF` can point `offset` well past
`cur_nsf->data + cur_nsf->length`.

No bounds check compares `roffset` against `cur_nsf->length`. The resulting
out-of-bounds pointer is stored in `cpu->mem_page[cpu_page]`, and the NES
6502 CPU emulator reads and writes through it during music playback — a
heap OOB read/write primitive driven by the crafted NSF file.

The `ASSERT` at line 288 validates the non-bank-switched path only;
bank-switched NSFs skip it entirely.

## Impact

Heap out-of-bounds read and write during NSF playback. Any application using
nosefart to play untrusted `.nsf` files is affected. The OOB access is driven
by the 6502 instruction stream, which is itself attacker-controlled, making
the heap corruption partially controllable.

## Proof of concept

A crafted NSF file with bank-switch mode enabled and `bankswitch_info[0]` set
to 0xFF triggers an out-of-bounds page pointer. Confirmed via static analysis
of the offset arithmetic and control-flow tracing through the CPU emulator.
Crafted sample available on request; not published inline.

## Suggested fix

Bounds-check the offset before installing the page pointer:

```c
if (roffset < 0 || (uint32)(roffset + 0x1000) > cur_nsf->length) {
    return;   /* invalid bank, ignore */
}
```

## Disclosure

- **Vendor:** not contacted. The project is unmaintained (last activity ~2003).
- **Public:** this advisory.
- **CVE:** not yet requested.

## Timeline

- `2026-11-04` — source audit; vulnerability identified.
- `2026-12-04` — public advisory.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
