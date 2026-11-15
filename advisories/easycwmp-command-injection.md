# easycwmp: OS command injection via SetParameterValues

| | |
|---|---|
| **Project** | easycwmp — open-source TR-069 (CWMP) client for CPE / routers |
| **Component** | `ext/openwrt/scripts/functions/common/common` and `ext/openwrt/scripts/easycwmp.sh` |
| **Affected** | All versions. Upstream (`github.com/pivasoftware/easycwmp`) is unmaintained (last push 2021-08). Audited at master `6094b86`. |
| **Type** | CWE-78: OS Command Injection |
| **Severity** | Critical — CVSS 3.1 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8 (see precondition under Impact) |
| **Status** | Reported; publicly disclosed |

## Summary

A parameter value from a CWMP `SetParameterValues` request is reconstructed into a
shell command and run through `eval`, so a value containing command substitution
executes as the easycwmp user — root on most CPE.

## Affected code

A parameter value is written into the per-parameter command file wrapped in double
quotes — `functions/common/common:687`:

```sh
echo "$refparam<delim>$setcmd \"$val\"<delim>$getcmd" >> $set_command_tmp_file
```

That line is later read back and executed with `eval` — `easycwmp.sh:422-424`:

```sh
local setcmd=${line#*<delim>}
setcmd=${setcmd%<delim>*}
eval "$setcmd"
```

## Details

`$val` is the attacker-supplied parameter value. It ends up inside double quotes
that `eval` then re-parses. Double quotes do not stop command substitution, and the
`eval` runs it, so a value such as `` `id` `` or `$(id)` is executed as a shell
command. The independent ipTIME firmware advisory (cybersecurity-help VU131145)
describes the same class of issue in the same handling logic.

## Impact

Remote code execution as the easycwmp user, which is root on most CPE. Reachable
from the ACS side via `SetParameterValues`, so it is exploitable by anyone who
controls, has compromised, or can impersonate the ACS the device talks to (the
standard TR-069 threat model: rogue/MITM ACS, or a compromised management server).
The CVSS vector reflects that worst-case remote-root outcome.

## Proof of concept

The two steps above were reproduced as a standalone shell script (write the
double-quoted value to a temp file, read it back, `eval` it). Both `$(...)` and
backtick payloads in the value execute. No weaponized payload is published here.

## Suggested fix

Stop `eval`-ing a reconstructed command string. Pass the value to the set function
as a positional argument instead of splicing it into a string, or, at minimum,
reject values containing shell metacharacters before they reach `eval`:

```sh
case "$val" in
  *[\`\$\;\&\|\<\>]*) return 1 ;;   # reject shell metacharacters
esac
```

## Disclosure

- **Vendor:** both published project contacts bounced
  (`emna.trigui@pivasoftware.com` and `mohamed.kallel@pivasoftware.com`,
  "mailbox unavailable"). The repository is unmaintained and has no security
  policy, so there was no private channel.
- **Public:** GitHub issue on the project, 2026-11-14 —
  https://github.com/pivasoftware/easycwmp/issues/56
- **CVE:** requested via MITRE CNA-LR, pending assignment.

## Timeline

- `2026-11-10` — source review; confirmed via shell reproduction.
- `2026-11-11` — private emails to the project addresses; both bounced.
- `2026-11-14` — public disclosure filed as a GitHub issue.

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
