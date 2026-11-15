# FreeBSD nfsserver: COPY/CLONE used the wrong export for the write check

| | |
|---|---|
| **Project** | FreeBSD kernel — NFSv4.2 server |
| **Component** | `sys/fs/nfsserver/nfs_nfsdserv.c` |
| **Affected** | FreeBSD kernel; fixed in 16.0-CURRENT |
| **Type** | CWE-863: Incorrect Authorization |
| **Severity** | Low — correctness fix (not exploitable in practice; see note) |
| **Class** | Correctness |
| **Status** | Fixed (committed) |

## Summary

The destination write-permission check for NFSv4.2 COPY and CLONE evaluated the
`-strictaccess` flag of the **source** export instead of the **destination**
export.

## Affected code

`nfsrvd_copy_file_range()` and `nfsrvd_clone()` guarded the destination `VWRITE`
check with `NFSVNO_EXSTRICTACCESS(exp)` (source export) rather than
`NFSVNO_EXSTRICTACCESS(toexp)` (destination export).

## Details

The checks pass the destination vnode and export (`tovp`, `toexp`) correctly, but
the condition deciding whether to run the check used the source export. In theory,
if the source export was non-strict and the caller owned the source file, the
destination strict-access check could be skipped.

## Impact — note

In practice this is harmless. The maintainer (rmacklem) notes that
`NFSVNO_EXSTRICTACCESS()` is a placeholder for a site that would deny the file
owner write access despite mode bits; it exists as an export option that, in his
words, "no one has ever even wanted" and that would break many applications if
enabled. So the fix is a **correctness** change, not an exploitable bypass. It is
listed here for completeness because it is an authorization-path fix.

## Suggested fix (applied)

Evaluate `NFSVNO_EXSTRICTACCESS(toexp)` (destination export) for the destination
check.

## Disclosure

- **Vendor:** FreeBSD, via public code review.
- **Public / fix:** commit `d5c2465af843`, [reviews.freebsd.org/D60952](https://reviews.freebsd.org/D60952) (reviewed rmacklem, markj).
- **CVE:** not pursued (correctness).

## Timeline

- `2026-10-29` — committed to FreeBSD main.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
