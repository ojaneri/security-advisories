# FreeBSD cryptodev: key material left in freed kernel memory

| | |
|---|---|
| **Project** | FreeBSD kernel — `/dev/crypto` (OpenCrypto) |
| **Component** | `sys/opencrypto/cryptodev.c` |
| **Affected** | FreeBSD kernel; fixed in 16.0-CURRENT, MFC in progress |
| **Type** | CWE-226: Sensitive Information in Reused Resource (also CWE-459) |
| **Severity** | Low — CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` = 3.3 |
| **Status** | Fixed (committed) |

## Summary

Cipher and MAC keys passed through `/dev/crypto` are released with `free()`,
leaving the key bytes in freed kernel memory instead of being wiped.

## Details

`/dev/crypto` copies cipher and MAC key material from userland into kernel
allocations. On session teardown and on the setup error path those allocations
are released with `free()`, which does not clear the contents. The key bytes
remain in freed kernel heap memory until the allocation is reused, where another
primitive (a kernel-memory-disclosure bug, or allocator reuse) could expose them.

## Impact

Secret key material persists in freed kernel memory. On its own this is not
directly exploitable — it is a defense-in-depth gap that raises the value of any
separate kernel read primitive. CWE-226.

## Suggested fix (applied)

Use `zfree()` so the key is zeroed on teardown and on the error path:

```c
zfree(key, M_XDATA);   /* was free() */
```

## Disclosure

- **Vendor:** FreeBSD, via public code review.
- **Public / fix:** commit `edaa6ba7be86`, [reviews.freebsd.org/D61324](https://reviews.freebsd.org/D61324) (reviewed markj).
- **CVE:** not pursued; fixed through FreeBSD's process.

## Timeline

- `2026-11-09` — committed to FreeBSD main.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
