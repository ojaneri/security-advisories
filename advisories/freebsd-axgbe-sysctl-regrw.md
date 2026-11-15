# FreeBSD axgbe: arbitrary hardware register read/write via sysctl debug interface

| | |
|---|---|
| **Project** | FreeBSD kernel — AMD 10GbE (axgbe) driver |
| **Component** | `sys/dev/axgbe/xgbe-sysctl.c` |
| **Affected** | FreeBSD kernel with the axgbe driver; fixed in 16.0-CURRENT |
| **Type** | CWE-284 / CWE-787: Improper Access Control / Out-of-bounds Write |
| **Severity** | Medium — CVSS 3.1 `AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L` = 4.2 (hardening) |
| **Class** | Hardening — requires root sysctl write |
| **Status** | Fixed (committed) |

## Summary

The axgbe register-debug sysctls accepted an arbitrary hardware register offset
and value and passed them straight to the bus/MDIO accessors, letting a
privileged user read or write any offset in the mapped PCI BAR.

## Affected code

`sys/dev/axgbe/xgbe-sysctl.c` — the `xgmac_register`, `xpcs_register`,
`xprop_register` and `xi2c_register` nodes (`CTLFLAG_RWTUN`, enabled in production)
take an offset and value with no bounds check:

```c
sscanf(buf, "%x", &value);
XGMAC_IOWRITE(pdata, pdata->sysctl_xgmac_reg, value);   /* offset unbounded */
```

## Details

The offset written via these sysctls reaches `bus_write_4()` / `bus_read_4()` or
MDIO operations directly. Without a bound on the offset, a root user can read or
write any location in the mapped register window — DMA descriptors, interrupt
masks, MAC configuration, etc.

## Impact

Arbitrary hardware register manipulation within the device's BAR. Requires root
sysctl-write access, so hardening of a debug interface rather than a privilege
boundary crossing.

## Suggested fix (applied)

Bound the offset to the mapped register window in the sysctl parser (`get_val()`).

## Disclosure

- **Vendor:** FreeBSD, via public code review.
- **Public / fix:** commit `5523a8ba6f61`, [reviews.freebsd.org/D61339](https://reviews.freebsd.org/D61339). (An earlier GitHub PR #2488 was closed; FreeBSD lands kernel changes through Phabricator.)
- **CVE:** not pursued (hardening).

## Timeline

- `2026-11-10` — committed to FreeBSD main.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
