# FreeBSD su/login: heap over-read in the environment export filter

| | |
|---|---|
| **Project** | FreeBSD base — `su(1)` and `login(1)` |
| **Component** | `usr.bin/su/su.c` (`ok_to_export()`), `usr.bin/login/login.c` (`export()`) |
| **Affected** | FreeBSD base; fixed in 16.0-CURRENT, MFC in progress |
| **Type** | CWE-125: Out-of-bounds Read |
| **Severity** | Low — CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:L` = 3.9 |
| **Status** | Fixed (committed) |

## Summary

The environment-export filter in `su` and `login` reads one byte past a short
heap-allocated environment entry while deciding whether to drop a blocked
variable.

## Affected code

`ok_to_export()` / `export()` test `s[n]` before `strncmp(s, *pp, n)` has
confirmed that `s` is at least `n` bytes long, where `n` is the length of the
blocked variable name:

```c
if (s[n] == '=' && strncmp(s, *pp, n) == 0) ...   /* s[n] read before the length is known */
```

## Details

`s` is a PAM environment entry (name=value). `n` is the length of a name on the
block list. When the entry is shorter than that name, `s[n]` reads past the end
of the entry's heap allocation before the `strncmp()` would have stopped at the
NUL terminator.

## Impact

A one-byte out-of-bounds heap read in two set-user-ID-adjacent programs. The
input comes from the PAM environment, so it needs a PAM module or configuration
that places a short entry; impact is a bounded over-read (crash or minor
information exposure), not a write.

## Suggested fix (applied)

Do the `strncmp()` first — it stops at `s`'s NUL terminator and never reaches the
`s[n]` boundary:

```c
if (strncmp(s, *pp, n) == 0 && s[n] == '=') ...
```

## Disclosure

- **Vendor:** FreeBSD, via public code review.
- **Public / fix:** commit `e1b5e1f9ddac`, [reviews.freebsd.org/D61420](https://reviews.freebsd.org/D61420) (reviewed des, markj).
- **CVE:** not pursued; fixed through FreeBSD's process.

## Timeline

- `2026-11-12` — committed to FreeBSD main.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
