# <project>: <short title>

| | |
|---|---|
| **Project** | <name + what it is> |
| **Component** | <file / function> |
| **Affected** | <versions, or "all; unmaintained" + commit audited> |
| **Type** | <CWE-NNN: name> |
| **Severity** | <Low/Medium/High> — CVSS 3.1 `<vector>` = `<score>` |
| **Status** | <reported / disclosed / fixed> |

## Summary

<one or two plain sentences: what the bug is and what an attacker gets.>

## Affected code

`<file>:<line>`:

```c
<the vulnerable lines>
```

## Details

<how the bug works: the data flow from attacker-controlled input to the sink,
why the check is missing, what the bound actually is.>

## Impact

<what exploitation yields — crash / info leak / write / RCE — and the reachability
(who can reach it, what input, any preconditions).>

## Proof of concept

<how it was demonstrated: crafted input + tool (ASAN/Valgrind) + the observed
result. Crafted samples available on request; not published inline.>

## Suggested fix

```c
<the fix, or a clear description>
```

## Disclosure

- **Vendor:** <who, when, outcome — or why unreachable/abandoned>
- **Public:** <venue + link, or "pending">
- **CVE:** <requested via MITRE CNA-LR, pending assignment — or the assigned ID>

## Timeline

- `YYYY-MM-DD` — <event>

## Credit

Found and reported by [Osvaldo Janeri Filho](https://www.linkedin.com/in/ojaneri).
