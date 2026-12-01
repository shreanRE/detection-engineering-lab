# Detecting Registry Run Key Persistence in a Home Lab (T1547.001)

## TL;DR

I simulated Registry Run Key persistence (MITRE ATT&CK T1547.001) with Atomic Red Team, traced every event it produced in Elastic, and built a detection for it. The rule itself took five minutes. Tuning it took hours, and taught me more: the "HKCU" path never appears in the logs, excluding processes by name is a trap, KQL cannot wildcard paths with spaces, and a Sigma converter happily produced a rule that also matched registry deletions.

## Lab setup

| Component | What I used |
| --- | --- |
| Hypervisor | VMware Workstation |
| Victim | Windows 11 Enterprise (evaluation) VM |
| Endpoint telemetry | Sysmon with the sysmon-modular config, Security 4688 with command lines, PowerShell Script Block Logging (4104) |
| Shipper | Winlogbeat 9.5.5 |
| SIEM | Elasticsearch and Kibana 9.5.5 on an Ubuntu VM (Docker) |
| Attack simulation | Atomic Red Team (Invoke-AtomicRedTeam) |

## The technique

Windows runs every value under these keys when a user logs on (Run) or once at next logon (RunOnce):

```
HKCU\Software\Microsoft\Windows\CurrentVersion\Run
HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
HKLM\Software\Microsoft\Windows\CurrentVersion\Run
HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
```

Write a path to your payload there and it survives reboots. It is one of the oldest persistence tricks, and still everywhere.

## Running the Atomic test

After a VM snapshot, I read the test first, then ran it:

```powershell
Invoke-AtomicTest T1547.001 -TestNumbers 1 -ShowDetails
Invoke-AtomicTest T1547.001 -TestNumbers 1
```

Under the hood it runs:

```
cmd.exe /c REG ADD "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /V "Atomic Red Team" /t REG_SZ /F /D "C:\Path\AtomicRedTeam.exe"
```

Afterwards I ran the same command with `-Cleanup` and reverted the snapshot.

## What the attack left behind

One Atomic run produced a clean four-event chain across three log sources:

| # | Source | Event | What it showed |
| --- | --- | --- | --- |
| 1 | PowerShell | 4104 | `Invoke-AtomicTest T1547.001 -TestNumbers 1` as plain text |
| 2 | Sysmon | 1 | PowerShell spawned `cmd.exe /c REG ADD ...` |
| 3 | Sysmon | 1 | `cmd.exe` spawned `reg.exe` |
| 4 | Sysmon | 13 | Value `Atomic Red Team` set under `...\CurrentVersion\Run`, data `C:\Path\AtomicRedTeam.exe` |

Event 13 is the one that matters for persistence: it records the write itself, no matter which tool did it (`reg.exe`, PowerShell's `Set-ItemProperty`, or a direct API call).

### Gotcha 1: HKCU is not in the logs

The command wrote to `HKCU\...`, but Sysmon logged:

```
HKU\S-1-5-21-...-1001\Software\Microsoft\Windows\CurrentVersion\Run\Atomic Red Team
```

HKCU is only an alias for `HKEY_USERS\<current user's SID>`. A rule that searches for the string `HKCU\Software\...` would never fire. Match the part that never changes instead: `\CurrentVersion\Run`.

## Building the detection

### v1: catch everything

```
event.module : "sysmon" and event.code : "13" and registry.path : *\\CurrentVersion\\Run*
```

Over seven days it caught the Atomic test, plus legitimate software adding itself to startup: Microsoft Edge (`msedge.exe`) and the Edge WebView installer (`setup.exe`).

### v2: exclude by name (a trap)

My first instinct was `and not process.name : ("setup.exe" or "msedge.exe")`. It removed the noise, but `setup.exe` is one of the most common names attackers give their payloads. Excluding by name means any malware called `setup.exe` walks straight past the rule.

### Gotcha 2: exclude by full path instead

Event 13 has no `OriginalFileName`, so the strongest field available is the full image path. The Edge installer path contains a version number that changes on every update:

```
C:\Program Files (x86)\Microsoft\EdgeWebView\Application\157.0.4341.60\Installer\setup.exe
C:\Program Files (x86)\Microsoft\EdgeWebView\Application\158.0.4370.33\Installer\setup.exe
```

So I wildcarded only the version folder and kept the rest anchored to `Program Files (x86)`, which needs admin rights to write to. Excluding every folder named `Installer` would have let an attacker hide in `AppData\Installer\`.

### Gotcha 3: KQL cannot wildcard a path with spaces

Inside quotes, `*` is literal in KQL. Unquoted, spaces break the value even when escaped. `Program Files (x86)` made the wildcard impossible, so I switched to ES|QL.

### Final rule (ES|QL)

```
FROM winlogbeat-*
| WHERE event.module == "sysmon" AND event.code == "13"
| WHERE registry.path LIKE "*\\\\CurrentVersion\\\\Run*"
| WHERE process.executable != "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"
| WHERE NOT process.executable LIKE "C:\\\\Program Files (x86)\\\\Microsoft\\\\Edge*\\\\Application\\\\*\\\\Installer\\\\setup.exe"
| KEEP @timestamp, process.executable, registry.path, registry.data.strings
```

Inside `LIKE`, a backslash is also an escape character, so every literal backslash is written four times. With `!=` it is a normal string, so two are enough.

**Result:** 1 true positive per Atomic run, 0 false positives over seven days.

## Making it portable with Sigma

ES|QL only runs in Elastic. Sigma describes the same logic in neutral YAML, and `sigma-cli` translates it for any SIEM.

```yaml
title: Registry Run Key Persistence by Non-Installer Process
id: f2091f75-a5b6-4b8c-a70a-9db3a447e000
status: experimental
description: Detects a value written under a Run or RunOnce key, excluding known Edge installers.
references:
    - https://attack.mitre.org/techniques/T1547/001/
author: Shrean
date: 2026-11-30
tags:
    - attack.persistence
    - attack.t1547.001
logsource:
    category: registry_set
    product: windows
detection:
    selection:
        EventType: SetValue
        TargetObject|contains:
            - '\CurrentVersion\Run\'
            - '\CurrentVersion\RunOnce\'
    filter_msedge:
        Image: 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
    filter_edge_installer:
        Image: 'C:\Program Files (x86)\Microsoft\Edge*\Application\\*\Installer\setup.exe'
    condition: selection and not 1 of filter_*
falsepositives:
    - Legitimate software that adds itself to startup
level: medium
```

Converted with:

```powershell
sigma convert -t lucene -p ecs_windows runkey_persistence.yml
```

The first version converted cleanly and was still wrong in four ways. Testing every conversion against real data caught all of them:

| Problem | Cause | Fix |
| --- | --- | --- |
| The installer wildcard matched nothing | In Sigma, `\*` escapes the wildcard, so `Application\*\Installer` meant a folder literally named `*` | Write `Application\\*\Installer` |
| The Edge filter silently did nothing | The pipeline used `process.executable.caseless`, a field my Winlogbeat data does not have, so the `NOT` matched everything | Use `process.executable` in the converted query |
| `RunNotification` showed up | `\CurrentVersion\Run*` also matches non-autostart keys | Match `\Run\` and `\RunOnce\` exactly |
| `runonce.exe` showed up on `RunOnce` | It deletes RunOnce entries after running them (Event 12), and the converted query never filtered on event type | Add `EventType: SetValue` to the selection |

After the fixes, the converted query returned only the two Atomic runs over seven days.

## Blind spots

What this rule does not catch, on purpose or not:

- **Other autostart locations.** Startup folders, Winlogon keys, services, scheduled tasks and WMI subscriptions are separate techniques that need their own rules.
- **A payload planted inside an excluded path.** An attacker with admin rights could drop a binary at the Edge installer path. The exclusion trusts that admin-only folder.
- **Missing telemetry.** If Sysmon is stopped, misconfigured or blinded, Event 13 never exists. The rule is only as good as the sensor under it.
- **Noise from new software.** Every installed app that adds itself to startup is a new false positive to review and tune.

A stronger next version would also score the value's data: a Run key pointing into `AppData`, `Temp`, `Public` or `Downloads`, or at a path that does not exist (like `C:\Path\AtomicRedTeam.exe`), deserves a higher severity.

## Lessons learned

1. The log never says what the command said. `HKCU` became `HKU\<SID>`.
2. Exclude by full path (or signer), never by process name.
3. Know your query language's quirks: KQL wildcards and spaces, `LIKE` and backslashes, case-sensitive keyword fields.
4. A converter is not a test. The converted Sigma rule looked fine and was wrong four times.
5. Event types matter. A registry rule without an event-type filter also matches deletions.
