# Windows Investigation Lab Report

| | |
|---|---|
| **Host investigated** | DESKTOP-00MF5I9 (VirtualBox VM `WILR-Victim`) |
| **Incident time** | 29 December 2026, 21:00:01 to 21:00:07 UTC (30 December, 02:30 IST) |
| **Type** | Controlled lab simulation. No real malware was used. |

All times are UTC unless stated otherwise. India Standard Time is UTC + 5:30.

## 1. Executive Summary

On 29 December 2026, a script run with administrator rights under the `analyst` account made four unauthorised changes to a Windows 11 machine in about three seconds. It set up two ways to restart itself at logon, created a backdoor through a new administrator account named `svc_helpdesk`, and then cleared the Windows Security log to hide its activity.

The attempt to hide failed. Sysmon and PowerShell logs were untouched, clearing the log created its own alert record, and nine events from just before the clear survived in the Security log itself, including the creation of the new account.

We found no sign that the persistence ran or that the new account was used before evidence was collected. The planted script contains only a comment and does nothing. If this were a real incident, the machine should be treated as fully compromised, because the attacker held administrator rights.

## 2. Scope & Environment

| Item | Detail |
|---|---|
| Operating system | Windows 11 Pro, build 26300.9457 |
| Virtual machine | VirtualBox 7.2.24, 4 GB RAM, 2 CPUs, 80 GB disk, TPM 2.0, Secure Boot on |
| Network | NAT during setup; virtual cable disconnected before the incident |
| Logging | Sysmon 15.31 (SwiftOnSecurity configuration), PowerShell script block logging, process creation auditing with command lines, Task Scheduler operational log |
| Baseline | Snapshot `clean-instrumented`, taken just before the incident |

**Evidence collected:** seven event logs, four registry hives, 142 Prefetch files, Amcache, and lists of users, tasks and startup entries. Two more files, the planted script and the scheduled task definition, were collected about four minutes later.

**Not covered:** memory was not captured, so anything that existed only in memory is outside this report. How an attacker would first have gained access was not simulated.

## 3. Timeline of Events

| Time (UTC) | Event | Evidence |
|---|---|---|
| 21:00:01.132 | `cmd.exe` starts `C:\Tools\run34.cmd` as `analyst` with high (administrator) integrity. Its parent is `explorer.exe`, so it was launched from the desktop. | Sysmon 1, record 95 |
| 21:00:01.288 | PowerShell runs `phase3-incident-simulation.ps1` with `-ExecutionPolicy Bypass` | Sysmon 1, record 96 |
| 21:00:03.426 | Full text of the script is logged | PowerShell 4104, record 28 |
| 21:00:04.103 | `svchost_update.ps1` is written to the user's AppData folder | Sysmon 11, record 98 |
| 21:00:04.140 | Run key value `WindowsUpdateHelper` is created, pointing to that script | Sysmon 13, record 99 |
| 21:00:07.079 | Scheduled task `MicrosoftEdgeUpdateTaskMachine` is created, pointing to the same script | Sysmon 11, record 102; Task Scheduler 106, record 59 |
| 21:00:07.257 | Local account `svc_helpdesk` is created, then enabled | Security 4720 and 4722, records 1231 and 1232 |
| 21:00:07.331 | `svc_helpdesk` is added to the Administrators group | Security 4732, record 1237 |
| 21:00:07.364 | `wevtutil.exe cl Security` is run | Sysmon 1, record 103; Security 4688, record 1238 |
| 21:00:07.392 | Security log is cleared by `analyst` | Security 1102, record 1229 |
| 21:00:07.474 | Evidence collection begins | Sysmon 1, record 104 |

### Finding: the log clear did not remove everything

The log-cleared event (1102) is record 1229, stamped 21:00:07.392. Records 1230 to 1238 come *after* it in the log but carry *earlier* times, from 21:00:07.256 to 21:00:07.365. They include the creation of the account and its promotion to administrator.

The likely explanation is that Windows was still holding these events in memory when the log was cleared, and wrote them to the new, empty log afterwards. We did not test this separately. Either way, sorting this log by time alone would hide the pattern; record numbers reveal it.

### Clock reliability

The machine's clock moved back by 5 hours 30 minutes at 20:36:30 UTC, when Windows setup applied the India time zone, and was adjusted forward by about 5.6 minutes at 20:42:50. Both changes came before the incident, and no later change was recorded. Two unrelated `REGSVR32.EXE` Prefetch entries carry times about five hours ahead. These look like leftovers from the setup period, but were not fully explained.

## 4. Indicators of Compromise (IOCs)

| Type | Indicator |
|---|---|
| File | `C:\Users\analyst\AppData\Roaming\Microsoft\Windows\svchost_update.ps1` |
| File hash (SHA-256) | `B70A9BB3EFF6DA54A42F84721FF24107F422BAF993B8888DB4CB526644608A11` |
| Registry value | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\WindowsUpdateHelper` |
| Scheduled task | `\MicrosoftEdgeUpdateTaskMachine`, runs at logon with highest privileges |
| Local account | `svc_helpdesk`, SID ending `-1001`, member of Administrators |
| Command line | `wevtutil.exe cl Security` |
| Command line | `powershell.exe -WindowStyle Hidden -File "...\svchost_update.ps1"` |
| Network | None. The machine was disconnected from the network. |

The names were chosen to look normal. The real Microsoft Edge tasks have similar names but run Edge's updater, not PowerShell from a user's folder. `svchost` is a genuine Windows program, but it is never a PowerShell script in AppData.

### MITRE ATT&CK mapping

| Technique | ID | Observed as |
|---|---|---|
| Registry Run Keys / Startup Folder | T1547.001 | `WindowsUpdateHelper` value |
| Scheduled Task | T1053.005 | `MicrosoftEdgeUpdateTaskMachine` |
| Create Account: Local Account | T1136.001 | `svc_helpdesk` |
| Clear Windows Event Logs | T1070.001 | `wevtutil cl Security` |

## 5. Root Cause & Impact

**Root cause.** The changes were made by a PowerShell script run from the `analyst` desktop session with administrator rights. No software vulnerability was involved: `analyst` is an administrator, and the User Account Control prompt was approved. In this lab, the investigator started the script on purpose.

**Impact.**

- **Persistence:** two independent methods were in place and would have run at the next logon. No record shows that the scheduled task ran.
- **Access:** an extra administrator account existed. The surviving Security log shows no logon by it. That log only covers the period up to collection, seconds later.
- **Log integrity:** Security log entries from before the clear were lost, apart from the events described in section 3.
- **Data:** no data theft or damage was seen, and the planted script does nothing.

## 6. Recommendations

**Clean up this machine**

1. Restore the `clean-instrumented` snapshot. On a real machine, rebuild it instead of removing items one by one, because the attacker had administrator rights.
2. Reset the password of `analyst` and of any other account used on the machine.

**Prevent it**

3. Use a standard account for daily work and a separate one for administration.
4. Limit which scripts can run, using Windows App Control or AppLocker. PowerShell's execution policy is not a security barrier; this script bypassed it with one option.

**Detect it sooner**

5. Send logs to a separate system as they are created, so clearing them locally does not destroy them.
6. Alert on Security event 1102, on 4720 followed by 4732 for the same account, and on Run keys or scheduled tasks that start PowerShell from a user folder.
7. Keep Sysmon and script block logging on. They recorded most of this incident and were not affected by the log clear.

## 7. Appendices

### A. Evidence integrity

- `evidence/manifest.csv` lists 160 files with SHA-256 hashes taken inside the VM. All 160 were hashed again after copying to the host, and all matched.
- `evidence/Supplemental/manifest-supplemental.csv` covers the two files collected later. The planted script's hash was also confirmed inside the VM. The task definition is a text export, so its hash identifies the export and not the original file.
- The collection script ran on the live machine and left its own traces. For example, `wevtutil.exe` and `reg.exe` run counts in Prefetch include the collection itself.

### B. Tools

| Tool | Version | Used for |
|---|---|---|
| Sysmon | 15.31 | Recording activity on the machine |
| EvtxECmd | 2026.12.0 | Parsing event logs |
| PECmd | 2026.11.0 | Parsing Prefetch |
| AmcacheParser | .NET 10 build | Parsing Amcache |
| PowerShell `Get-WinEvent` | 5.1 | Checking individual events |

### C. Files

- `evidence/`: original collected files. The public repository holds only a safe subset, without the registry hives and most logs.
- `analysis/key-events.csv`: the incident timeline, produced by `scripts/phase5-analyze.ps1`
- `scripts/`: the scripts used for setup, simulation, collection and analysis. The collection script was improved after this run so that it also gathers the planted script and task definition.
