# easycwmp: SSRF in the Download / Upload handlers

| | |
|---|---|
| **Project** | easycwmp — open-source TR-069 (CWMP) client for CPE / routers |
| **Component** | `ext/openwrt/scripts/easycwmp.sh` |
| **Affected** | All versions. Upstream (`github.com/pivasoftware/easycwmp`) is unmaintained (last push 2021-08). Audited at master `6094b86`. |
| **Type** | CWE-918: Server-Side Request Forgery |
| **Severity** | Medium — CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` = 5.3 (higher where cloud-metadata endpoints are reachable) |
| **Status** | Reported; publicly disclosed |

## Summary

The URLs from the CWMP `Download` and `Upload` commands are passed straight to
`wget` / `curl` with no validation, so the device can be made to fetch from or
reach arbitrary internal hosts.

## Affected code

Download URL → `wget`, `easycwmp.sh:293`:

```sh
wget -P $DOWNLOAD_DIR "$dw_url"
```

Upload URL → `curl`, `easycwmp.sh:317-332`, e.g.:

```sh
curl -T --connect-timeout 30 "/tmp/log$SERIAL_NUMBER.log" "$up_url"
```

## Details

`$dw_url` and `$up_url` come from the CWMP `Download` / `Upload` command and are
used without any check on protocol or destination. There is no filtering of
private, loopback, or link-local ranges, so a crafted command can make the device
issue requests to internal services or cloud-metadata endpoints
(e.g. `169.254.169.254`).

## Impact

The device can be coerced into making requests to attacker-chosen hosts it can
reach but the attacker cannot — internal management interfaces, other LAN hosts,
or a cloud provider's metadata service. Severity depends on what the device's
network position exposes; it is partly inherent to TR-069's file-transfer design,
but the absence of any range check makes it worse. Reachable from the ACS side,
same threat model as the command-injection issue.

## Proof of concept

A `Download` command with a URL pointing at an internal address causes the device
to issue the request via `wget`. Not exploited against any third-party host.

## Suggested fix

Validate the URL's host before calling `wget` / `curl` — resolve it and reject
private, loopback, and link-local ranges (and restrict the scheme to http/https):

```sh
# reject if the resolved host is in a private/loopback/link-local range
```

## Disclosure

- **Vendor:** both published project contacts bounced
  (`emna.trigui@pivasoftware.com` and `mohamed.kallel@pivasoftware.com`). The
  repository is unmaintained with no security policy, so there was no private
  channel.
- **Public:** GitHub issue on the project, 2026-11-14 —
  https://github.com/pivasoftware/easycwmp/issues/56
- **CVE:** requested via MITRE CNA-LR, pending assignment.

## Timeline

- `2026-11-10` — source review.
- `2026-11-11` — private emails to the project addresses; both bounced.
- `2026-11-14` — public disclosure filed as a GitHub issue.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
