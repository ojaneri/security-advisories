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
| [easycwmp: OS command injection via SetParameterValues](advisories/easycwmp-command-injection.md) | easycwmp (TR-069 client) | Command injection (CWE-78) | Critical | [GitHub #56](https://github.com/pivasoftware/easycwmp/issues/56) | requested (CNA-LR) |
| [easycwmp: SSRF in Download/Upload](advisories/easycwmp-ssrf.md) | easycwmp (TR-069 client) | SSRF (CWE-918) | Medium | [GitHub #56](https://github.com/pivasoftware/easycwmp/issues/56) | requested (CNA-LR) |
| [libdca: OOB read in scale-factor parsing](advisories/libdca-scalefactor-oob-read.md) | libdca (VideoLAN DTS decoder) | OOB read (CWE-125) | Medium | [oss-security](https://www.openwall.com/lists/oss-security/2026/11/14/16) | requested (CNA-LR) |
| [libdca: OOB read in the bitstream reader](advisories/libdca-bitstream-oob-read.md) | libdca (VideoLAN DTS decoder) | OOB read (CWE-125) | Medium | pending | requested (CNA-LR) |
| [libid3tag: integer overflow in string allocation](advisories/libid3tag-integer-overflow-string-alloc.md) | libid3tag (Tenacity ID3 parser) | Int overflow → heap overflow (CWE-190) | Medium | this advisory | requested (CNA-LR) |
| [libcdio: integer overflows in ISO 9660 and UDF directory buffer allocation](advisories/libcdio-iso9660-udf-integer-overflow.md) | GNU libcdio (CD I/O library) | Int overflow → heap overflow (CWE-190) | High | this advisory | not yet requested |
| [libmikmod: integer overflow in pattern allocation](advisories/libmikmod-pattern-alloc-integer-overflow.md) | libmikmod (module tracker library) | Int overflow → heap overflow (CWE-190) | High | this advisory | — |
| [libspeexdsp: integer overflow in echo canceller init](advisories/libspeexdsp-echo-canceller-integer-overflow.md) | SpeexDSP (Xiph.org audio DSP) | Int overflow → heap overflow (CWE-190) | High | this advisory | — |
| [dumb: integer overflow in sample data allocation](advisories/dumb-sample-alloc-integer-overflow.md) | dumb (IT/XM/S3M tracker library) | Int overflow → heap overflow (CWE-190) | High | this advisory | — |
| [libkss: integer overflow in bank size calculation](advisories/libkss-bank-overflow-oob.md) | libkss (MSX/KSS music player) | Int overflow → heap overflow (CWE-190) | High | this advisory | — |
| [HivelyTracker replay: integer overflow in PList allocation](advisories/libhvl-plist-alloc-integer-overflow.md) | HivelyTracker (AHX/HVL replay) | Int overflow → heap overflow (CWE-190) | High | this advisory | — |
| [nosefart: OOB access in NSF bank switching](advisories/nosefart-bankswitch-oob.md) | nosefart (NES NSF player) | OOB R/W (CWE-787/125) | High | this advisory | — |
| [libayemu: heap overflow in LHA5 decompressor via crafted VTX file](advisories/libayemu-vtx-lha5-heap-overflow.md) | libayemu (AY/YM chip emulator) | Heap overflow (CWE-122) | Medium | this advisory | — |
| [adplug: integer overflows in LDS parser allocation](advisories/adplug-lds-parser-integer-overflow.md) | adplug (AdLib/OPL parser library) | Int overflow → heap overflow (CWE-190) | High | this advisory | — |
| [libvgm: multiple memory safety vulnerabilities in VGM parser](advisories/libvgm-vgm-parser-multiple-overflows.md) | libvgm (VGM music player) | Int overflow + OOB (CWE-190/125) | High | this advisory | — |
| [libass: integer overflows in rasterizer and bitmap allocation](advisories/libass-rasterizer-allocation-overflows.md) | libass (subtitle renderer) | Int overflow → heap overflow (CWE-190) | High | this advisory | — |
| [WavPack: integer overflows in multichannel unpacking](advisories/libwavpack-unpack-integer-overflow.md) | WavPack (libwavpack audio codec) | Int overflow → heap overflow (CWE-190) | High | this advisory | — |
| [libsidplayfp: heap overflow in SID tune loading](advisories/libsidplayfp-fillram-heap-overflow.md) | libsidplayfp (C64 SID player) | Int overflow → heap overflow (CWE-190) | High | this advisory | — |

## FreeBSD (reported and fixed upstream)

Committed in the open via FreeBSD Phabricator. No CVEs pursued — fixed through
FreeBSD's own process; the hardening/correctness class is explained in
[REFERENCE.md](REFERENCE.md).

| Advisory | Component | Type | Class | Status |
|----------|-----------|------|-------|--------|
| [su/login heap over-read](advisories/freebsd-su-login-heap-over-read.md) | su / login | OOB read (CWE-125) | Security | Fixed |
| [cryptodev key material not cleared](advisories/freebsd-cryptodev-key-not-cleared.md) | /dev/crypto | Info in freed memory (CWE-226) | Security | Fixed |
| [bhyve qXfer integer overflow](advisories/freebsd-bhyve-qxfer-int-overflow.md) | bhyve gdb stub | Int overflow (CWE-190) | Security | Fixed |
| [ELF sh_info OOB (host panic)](advisories/freebsd-elf-shinfo-oob.md) | kernel ELF linker | OOB R/W (CWE-125/787) | Hardening | Fixed |
| [ELF DT_HASH OOB read](advisories/freebsd-elf-dthash-oob.md) | kernel ELF linker | OOB read (CWE-125) | Hardening | Fixed |
| [ELF linker hardening series](advisories/freebsd-elf-linker-hardening-series.md) | kernel ELF linker | Bounds / double-free | Hardening | Fixed |
| [axgbe sysctl register R/W](advisories/freebsd-axgbe-sysctl-regrw.md) | axgbe driver | Access control (CWE-284/787) | Hardening | Fixed |
| [alc RX descriptor OOB](advisories/freebsd-alc-rx-desc-oob.md) | alc driver | OOB R/W (CWE-125/787) | Hardening | In review |
| [nfsserver COPY/CLONE export check](advisories/freebsd-nfsserver-copy-clone-export.md) | NFSv4.2 server | Authorization (CWE-863) | Correctness | Fixed |
| [bsnmp short ASN.1 IpAddress](advisories/freebsd-bsnmp-asn1-ipaddr-uninit.md) | bsnmp | Uninitialised (CWE-457) | Correctness | Fixed |

## Reference

[REFERENCE.md](REFERENCE.md) explains the severity bands, the CWE types used, the
status terms (including "hardening fix"), and the CVE/CAN distinction.

## Format

New advisories follow [TEMPLATE.md](TEMPLATE.md).

## Author

[Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri)
