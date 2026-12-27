# Detection Engineering Lab

Home-lab detection engineering: simulate an ATT&CK technique, trace its telemetry in Elastic, and build and tune a detection for it.

## Writeups

| Technique | Writeup | Rule |
| --- | --- | --- |
| T1547.001 Registry Run Keys | [Detecting Run Key Persistence](writeups/T1547.001-run-key-persistence/README.md) | [Sigma](rules/sigma/runkey_persistence.yml) |

## Malware analysis

| Sample | Writeup | Rule |
| --- | --- | --- |
| Fake mParivahan Android banker | [Taking Apart a UPI and Card Stealer](writeups/android-fake-mparivahan-banker/README.md) | [YARA](rules/yara/android_fake_mparivahan_veltrix.yar) |

## Lab stack

Windows 11 victim VM with Sysmon (sysmon-modular), Security 4688 and PowerShell 4104 logging, shipped by Winlogbeat to Elasticsearch and Kibana. Attacks simulated with Atomic Red Team.
