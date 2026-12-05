# libid3tag: integer overflow in string allocation leads to heap buffer overflow

| | |
|---|---|
| **Project** | libid3tag — Tenacity's ID3 tag parsing library (fork of MAD libid3tag) |
| **Component** | `parse.c`, `utf16.c`, `utf8.c` — string decode/allocate functions |
| **Affected** | All versions prior to the fix (commit `7aa0aba`). Platforms where `id3_length_t` (`unsigned long`) is 32 bits, notably 64-bit Windows (LLP64). |
| **Type** | CWE-190: Integer Overflow or Wraparound → CWE-122: Heap-based Buffer Overflow |
| **Severity** | Medium — CVSS 3.1 `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H` = `6.5` (PoC demonstrates crash/DoS) |
| **Status** | Fixed |

## Summary

Integer overflows in the string allocation paths of `id3_parse_latin1()`,
`id3_parse_utf16()`, and `id3_parse_utf8()` allow a crafted ID3 tag to trigger a
zero-size `malloc` followed by a large `memcpy`, crashing any application that
parses untrusted MP3/ID3 data.

## Affected code

`parse.c`, `id3_parse_latin1()`:

```c
id3_ucs4_t *ucs4 = malloc((length + 1) * sizeof(*ucs4));
/* ... */
memcpy(ucs4, data, length * sizeof(*ucs4));
```

When `id3_length_t` is `unsigned long` (32 bits on Win64 LLP64), a tag carrying
`length == 0xFFFFFFFF` makes `length + 1` wrap to `0`. `malloc(0)` returns a
valid pointer, then `memcpy` attempts to write ~4 GB into it.

The same pattern exists in the UTF-16 and UTF-8 decoders, and in
`translate_TCON()` where unbounded genre-string scanning can overrun the decoded
buffer.

## Details

The `id3_length_t` type is `unsigned long`, which is 32 bits on Windows x64 and
32-bit platforms. The allocation expressions `(length + 1) * sizeof(...)` wrap
when `length` is close to `ULONG_MAX`. After the wrap, `malloc` allocates a
buffer far too small for the subsequent `memcpy` of `length` bytes.

The vulnerable length values come from ID3 tag frame headers, which are
attacker-controlled in a crafted MP3 file. No authentication or special
configuration is required — any application that parses ID3 tags from untrusted
files is exposed.

## Impact

Denial of service (crash) via heap buffer overflow. The `memcpy` with a ~4 GB
length faults immediately, so no controlled write primitive is achievable. Any
program linking libid3tag that processes untrusted MP3 files is affected.

## Proof of concept

A crafted MP3 file with an ID3v2 tag frame whose declared length approaches
`ULONG_MAX` triggers the overflow. Confirmed with AddressSanitizer (heap-buffer-
overflow in `id3_parse_latin1`). Crafted sample available on request; not
published inline.

## Suggested fix

The maintainers introduced `id3_util_stralloc()`, which performs the size
calculation in `size_t` and returns `NULL` on overflow, replacing the raw
`malloc(length + 1)` calls across all affected decoders.

## Disclosure

- **Vendor:** Tenacity / libid3tag maintainers (Avery King, Emily Mabrey).
  Acknowledged 2026-10-23; fix merged 2026-11-20 in
  [PR #67](https://codeberg.org/tenacityteam/libid3tag/pulls/67)
  (commit `7aa0aba7dc70c8f00bc1a921a3b485ca481d96bf`).
- **Public:** this advisory.
- **CVE:** [CVE-2026-145361](https://www.cve.org/CVERecord?id=CVE-2026-145361) — assigned by VulnCheck CNA (Scott Moore, 2026-12-04).

## Timeline

- `2026-10-21` — vulnerability reported to libid3tag maintainers via email.
- `2026-10-23` — Avery King acknowledged the report and forwarded to Emily Mabrey.
- `2026-11-03` — CVE request filed with MITRE CNA-LR.
- `2026-11-20` — fix merged in PR #67 (commit `7aa0aba`).
- `2026-12-03` — public advisory.
- `2026-12-04` — CVE-2026-145361 assigned by VulnCheck CNA.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
