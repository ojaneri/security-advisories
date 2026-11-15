# FreeBSD bhyve: integer overflow in the gdb-stub qXfer parser

| | |
|---|---|
| **Project** | FreeBSD — bhyve hypervisor, gdb debug stub |
| **Component** | `usr.sbin/bhyve/gdb.c` |
| **Affected** | FreeBSD base with bhyve; fixed in 16.0-CURRENT, MFC in progress |
| **Type** | CWE-190: Integer Overflow or Wraparound |
| **Severity** | Medium — CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:H` = 6.1 |
| **Status** | Fixed (committed) |

## Summary

The bhyve gdb-stub `qXfer` handler adds two attacker-influenced lengths that can
overflow `unsigned int`, taking the wrong branch and passing an unbounded length
onward.

## Affected code

`usr.sbin/bhyve/gdb.c` — the `qXfer` offset/length check:

```c
if (doff + dlen > ...)      /* doff + dlen overflows unsigned int */
    ...
append_binary_data(..., dlen);
```

## Details

`doff` (offset) and `dlen` (length) come from the gdb `qXfer` request. When both
are near `UINT_MAX`, `doff + dlen` wraps, the bounds comparison takes the wrong
branch, and an unbounded length reaches `append_binary_data()`.

## Impact

Reachable by a client connected to bhyve's gdb debug socket, which is enabled
with the `-G` option (a debugging feature, not on by default). Within that
context it leads to out-of-bounds access via the miscomputed length.

## Suggested fix (applied)

Rewrite the comparison so the addition cannot overflow (compare offset and length
against the limit separately).

## Disclosure

- **Vendor:** FreeBSD, via public code review.
- **Public / fix:** commit `5ce0ab735526`, [reviews.freebsd.org/D60847](https://reviews.freebsd.org/D60847) (reviewed markj). Fixes `f81cdf24ba54`.
- **CVE:** not pursued; fixed through FreeBSD's process.

## Timeline

- `2026-10-19` — committed to FreeBSD main.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
