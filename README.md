# Security advisories

Vulnerabilities I found through source review and reported under coordinated
disclosure. Each advisory records the bug, where it is in the code, a suggested
fix, how it was reported, and where it was disclosed.

A note on CVE IDs: where an advisory says "CVE requested (MITRE CNA-LR)", a request
has been filed with MITRE's CNA of Last Resort and a real CVE ID is pending
assignment. The `CAN-YYYY-NNNNNNN` strings some requests carry are MITRE request
tracking numbers, **not** CVE IDs, and are not used as public identifiers.

## Index

| Advisory | Project | Type | Severity | Public disclosure | CVE |
|----------|---------|------|----------|-------------------|-----|
| [libdca: OOB read in scale-factor parsing](advisories/libdca-scalefactor-oob-read.md) | libdca (VideoLAN DTS decoder) | OOB read (CWE-125) | Medium | [oss-security](https://www.openwall.com/lists/oss-security/2026/11/14/16) | requested (CNA-LR) |
| [libdca: OOB read in the bitstream reader](advisories/libdca-bitstream-oob-read.md) | libdca (VideoLAN DTS decoder) | OOB read (CWE-125) | Medium | pending | requested (CNA-LR) |

## Format

New advisories follow [TEMPLATE.md](TEMPLATE.md).

## Author

[Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri)
