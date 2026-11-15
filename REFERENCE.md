# Reference: severities, CWEs, and status terms

How to read the advisories in this repo.

## Severity (CVSS)

Scores are CVSS. The band comes from the base score:

| Band | CVSS base score |
|------|-----------------|
| Critical | 9.0 – 10.0 |
| High | 7.0 – 8.9 |
| Medium | 4.0 – 6.9 |
| Low | 0.1 – 3.9 |
| None | 0.0 |

Scoring rule used here: the vector reflects **only what the proof of concept
actually demonstrates**, not a hypothetical worst case. For an out-of-bounds
**read** that the PoC shows as a crash, availability is scored (`A:H`) but
confidentiality is left at `C:N` unless a real information leak is shown. CVSS
version (3.1 or 4.0) is stated per advisory.

## CWE types used

| CWE | Name | What it means here |
|-----|------|--------------------|
| CWE-78 | OS Command Injection | Untrusted input reaches a shell/command interpreter |
| CWE-121 | Stack-based Buffer Overflow | Write past a stack buffer |
| CWE-122 | Heap-based Buffer Overflow | Write past a heap allocation |
| CWE-125 | Out-of-bounds Read | Read outside the bounds of a buffer/array |
| CWE-190 | Integer Overflow or Wraparound | Arithmetic wraps, usually before an allocation |
| CWE-284 | Improper Access Control | A guarded operation is reachable without the intended check |
| CWE-770 | Allocation Without Limits | Unbounded allocation driven by input (resource exhaustion) |
| CWE-787 | Out-of-bounds Write | Write outside the bounds of a buffer/array |
| CWE-863 | Incorrect Authorization | An authorization check runs, but on the wrong subject/object |
| CWE-918 | Server-Side Request Forgery | Server is coerced into making attacker-chosen requests |

## Status terms

- **Reported** — sent to the vendor / maintainer.
- **Publicly disclosed** — published on an independent venue (oss-security),
  a project issue, or a public code review.
- **Fixed** — a fix has landed (or been accepted) upstream.
- **Hardening fix** — a defense-in-depth change for an issue that already
  requires a privilege or trust the attacker would normally have (e.g. root,
  or control of a hardware device / management server). Reported as a fix /
  patch rather than a vulnerability, because under the project's own security
  model it does not cross a trust boundary on its own.

## CVE / CAN

"CVE requested (MITRE CNA-LR)" means a request is filed and a CVE ID is pending
assignment. The `CAN-YYYY-NNNNNNN` strings are MITRE **request tracking numbers,
not CVE IDs**, and are never used as public identifiers.

## Author

[Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri)
