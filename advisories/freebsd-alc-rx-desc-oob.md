# FreeBSD alc: unvalidated hardware RX descriptor index

| | |
|---|---|
| **Project** | FreeBSD kernel — Atheros alc (AR813x/815x/816x/817x) driver |
| **Component** | `sys/dev/alc/if_alc.c` |
| **Affected** | FreeBSD kernel with the alc driver |
| **Type** | CWE-125 / CWE-787: Out-of-bounds Read/Write |
| **Severity** | Medium — hardening (requires malicious/compromised NIC) |
| **Class** | Hardening — untrusted hardware |
| **Status** | In review (accepted, not yet committed) |

## Summary

`alc_rxeof()` uses a 12-bit RX descriptor index supplied by the NIC to index a
256-entry ring without checking that the initial index is in range.

## Affected code

`sys/dev/alc/if_alc.c` — the index comes from DMA data via `RRD_RD_IDX` (0-4095)
and indexes `alc_rxdesc[]`, sized `ALC_RX_RING_CNT` (256):

```c
rx_cons = RRD_RD_IDX(rdinfo);                 /* 0..4095, from hardware */
...
rxd = &sc->alc_cdata.alc_rxdesc[rx_cons];     /* OOB if rx_cons >= 256 */
```

`ALC_DESC_INC` wraps the index during the loop, but the **initial** value from
hardware is never validated.

## Details

A malicious or compromised NIC (or firmware) can place a descriptor index `>= 256`
in the RX return descriptor, so the first array access reads/writes past the
256-entry ring into adjacent kernel memory.

## Impact

Kernel memory corruption driven by untrusted hardware. Defense-in-depth: it
requires control of the NIC, which is outside the normal software threat model.

## Suggested fix (proposed)

Reject `rx_cons >= ALC_RX_RING_CNT` before the first array access.

## Disclosure

- **Vendor:** FreeBSD, via public code review — [reviews.freebsd.org/D61340](https://reviews.freebsd.org/D61340) (accepted; not yet committed).
- **CVE:** not pursued (hardening).

## Timeline

- `2026-10-20` — reported.
- In review; will update when committed.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
