# FreeBSD bsnmp: uninitialised bytes on a short ASN.1 IpAddress

| | |
|---|---|
| **Project** | FreeBSD base — bsnmp (contrib) |
| **Component** | `contrib/bsnmp/lib/asn1.c` (`asn_get_ipaddress_raw()`) |
| **Affected** | FreeBSD base; fixed in 16.0-CURRENT |
| **Type** | CWE-457: Use of Uninitialized Variable |
| **Severity** | Low — correctness fix (harmless for in-tree consumers; see note) |
| **Class** | Correctness |
| **Status** | Fixed (committed) |

## Summary

When decoding a short ASN.1 IpAddress, `asn_get_ipaddress_raw()` intended to pad
the 4-byte buffer but the padding loop never ran, leaving trailing bytes
uninitialised.

## Affected code

`asn_get_ipaddress_raw()` — the padding loop bound was the already-reached `len`,
so `addr[len..3]` stayed uninitialised after a short copy.

## Impact — note

Harmless for the in-tree consumers: `bsnmpd(1)` and `libbsnmpclient` zero the PDU
before decoding, so the uninitialised bytes are already zero. The fix matters for
out-of-tree users that do not pre-zero the buffer. Listed for completeness.

## Suggested fix (applied)

Pad `addr` to 4 bytes after a short copy.

## Disclosure

- **Vendor:** FreeBSD, via public code review.
- **Public / fix:** commit `b5e57452b62e`, [reviews.freebsd.org/D60923](https://reviews.freebsd.org/D60923) (reviewed harti, maxim).
- **CVE:** not pursued (correctness).

## Timeline

- `2026-10-29` — committed to FreeBSD main.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
