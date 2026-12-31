# CVE-2026-162913 — PoDoFo: Integer Overflow in PdfImage::getBufferSize()

- **CVE:** CVE-2026-162913 (request CAN-2026-2040571, MITRE CNA-LR)
- **Published:** 2026-12-31
- **Product:** PoDoFo (PoDoFo Project) — versions before 1.1.3
- **Component:** `PdfImage::getBufferSize()` in `src/podofo/main/PdfImage.cpp`
- **CWE:** CWE-190 — Integer Overflow or Wraparound
- **CVSS 3.1:** 7.4 — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` (as published in the CVE record)

## Description

PoDoFo before 1.1.3 has an integer overflow in `PdfImage::getBufferSize()`. The function computes the decoded image buffer size with 32-bit unsigned arithmetic (for example `4 * m_Width * m_Height` for RGBA output) from the Width and Height entries of an untrusted PDF image dictionary. For a 32768x32768 image the result wraps to 0, and `PdfImage::DecodeTo()` resizes the output buffer to the wrapped size before decoding the image into it, producing a heap buffer overflow.

## Fix

Fixed in PoDoFo 1.1.3 (commit cae99c4a7b4a45f286fcfe1e54f3319ab50a411d), which computes the size in 64-bit and caps image dimensions at 65535.

## References

- CVE record: https://www.cve.org/CVERecord?id=CVE-2026-162913
- Upstream advisory: https://github.com/podofo/podofo/security/advisories/GHSA-rrqr-28rx-wvxw
- Fix commit: https://github.com/podofo/podofo/commit/cae99c4a7b4a45f286fcfe1e54f3319ab50a411d
- Release 1.1.3: https://github.com/podofo/podofo/releases/tag/1.1.3

## Credit

Reported independently by Osvaldo J. Filho (vendor notified 2026-10-27). As noted in the CVE record, the issue was also found by the PoDoFo maintainer's own security audit.
