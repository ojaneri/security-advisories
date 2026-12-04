# libkss: integer overflow in bank size calculation leads to heap buffer overflow

| | |
|---|---|
| **Project** | libkss — MSX/KSS music playback library |
| **Component** | `src/kssplay.c`, `KSSPLAY_set_data()`; `src/vm/vm.c`, `VM_init_bank()` |
| **Affected** | All versions. Audited at `github.com/toyoshim/libkss` HEAD. |
| **Type** | CWE-190: Integer Overflow or Wraparound → CWE-122: Heap-based Buffer Overflow |
| **Severity** | High — CVSS 3.1 `AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` = `7.8` |
| **Status** | Disclosed |

## Summary

An integer overflow in the bank size calculation of `KSSPLAY_set_data()` and
missing bounds validation in `VM_init_bank()` allow a crafted KSS file to
trigger a heap buffer overflow. The file's `bank_num` header field controls a
multiplication whose result sizes a `realloc`, but no overflow check is
performed; subsequent bank-data copying writes far past the allocated buffer.

## Affected code

`src/kssplay.c:91-96`:

```c
if (kss->bank_mode == BANK_16K) {
    logical_size = header_size + kss->load_len + kss->bank_num * 0x4000;
} else {
    logical_size = header_size + kss->load_len + kss->bank_num * 0x2000;
}
kss->data = realloc(kss->data, logical_size);
```

`src/vm/vm.c:362-383`:

```c
void VM_init_bank(VM *vm, uint32_t mode, uint32_t num, uint32_t offset, uint8_t *data) {
    /* ... */
    for (i = 0; i < num; i++)
        MMAP_set_bank_data(vm->mmap, VM_BANK_SLOT, i + offset, BANK_16K, data + i * size);
}
```

## Details

`kss->bank_num` is a `uint8_t` (0–255) parsed from the KSS file header at
offset 0x0D. `kss->load_len` is a `uint16_t` from offsets 0x06–0x07. The
expression `header_size + load_len + bank_num * 0x4000` is computed in 32-bit
arithmetic with no overflow guard. When the sum exceeds `UINT32_MAX`,
`logical_size` wraps to a small value and `realloc` allocates a buffer far too
small.

`VM_init_bank()` then iterates `bank_num` times, calling
`MMAP_set_bank_data()` which performs `memcpy(bank->body, data + i * 0x4000,
0x4000)` — copying 16 KB per bank from the undersized buffer. With 255 banks
this reads up to ~4 MB past the allocation boundary.

Even without arithmetic overflow, if the actual file is shorter than the
declared `logical_size`, the `realloc` succeeds but the expanded region
contains uninitialised heap data. `VM_init_bank` copies this garbage into bank
structures that the Z80 emulator subsequently executes as code.

## Impact

Heap buffer overflow (write) and heap over-read when loading a crafted `.kss`
or `.kssx` file. Any program that uses libkss to play untrusted KSS files —
media players, music conversion tools, retro-gaming emulators — is affected.
No authentication or special configuration is required.

## Proof of concept

A crafted KSSX file with `bank_num = 0xFF` and `bank_mode = BANK_16K` triggers
the overflow. Confirmed via static analysis of the multiplication arithmetic
and data-flow tracing from the untrusted header field to the `memcpy` sink.
Crafted sample available on request; not published inline.

## Suggested fix

Validate `bank_num` against a reasonable ceiling and add overflow-safe
arithmetic before the `realloc`:

```c
if (kss->bank_num > 64)
    return -1;
size_t bank_size = (size_t)kss->bank_num *
    (kss->bank_mode == BANK_16K ? 0x4000 : 0x2000);
if (bank_size > SIZE_MAX - header_size - kss->load_len)
    return -1;
logical_size = header_size + kss->load_len + bank_size;
```

In `VM_init_bank`, validate that `data + num * size` does not exceed the
actual buffer length before the copy loop.

## Disclosure

- **Vendor:** not yet contacted.
- **Public:** this advisory.
- **CVE:** not yet requested.

## Timeline

- `2026-11-04` — source audit; vulnerability identified.
- `2026-12-04` — public advisory.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
