# Windows Investigation Lab

A home digital forensics lab. I built a Windows 11 virtual machine, ran a harmless simulated attack on it, collected the evidence, and wrote up what happened as a formal incident report.

**[Read the investigation report](report/investigation-report.md)**

## The main finding

The simulated attacker created a backdoor administrator account and then cleared the Security log to cover it up. The cover-up failed: **nine events survived the clear**, including the creation of the account.

They stand out because their record numbers come *after* the "log cleared" event, while their timestamps come *before* it. Windows was most likely still holding them in memory when the log was cleared, then wrote them to the new log.

You can check this yourself on Windows. The Security log is included in this repository:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\phase5-analyze.ps1
```

The script warns that some logs are missing, because only part of the evidence is published. It also rewrites `analysis/key-events.csv` with the events it can find.

## What the attack did

```mermaid
flowchart LR
    A[Script runs as<br/>administrator] --> B[Run key<br/>T1547.001]
    B --> C[Scheduled task<br/>T1053.005]
    C --> D[Backdoor admin account<br/>T1136.001]
    D --> E[Security log cleared<br/>T1070.001]
```

The IDs are [MITRE ATT&CK](https://attack.mitre.org/) techniques. No real malware was used: the planted script contains only a comment, and the VM's network was disconnected.

## How it was done

| Phase | What happens | Script |
|---|---|---|
| 1. Build | Create a Windows 11 VM with TPM 2.0 and Secure Boot | `build-autounattend-iso.ps1`, `phase1-create-vm.ps1` |
| 2. Instrument | Install Sysmon and turn on extra Windows logging | `phase2-instrument-victim.ps1` |
| 3. Simulate | Run the four attack techniques | `phase3-incident-simulation.ps1` |
| 4. Collect | Export logs, registry, Prefetch and Amcache, and hash every file | `phase4-collect-evidence.ps1` |
| 5. Analyze | Verify the hashes and build the timeline | `phase5-analyze.ps1` |
| 6. Report | Write up the findings | [`investigation-report.md`](report/investigation-report.md) |

**Tools:** VirtualBox, Sysmon with the SwiftOnSecurity configuration, PowerShell, and Eric Zimmerman's EvtxECmd, PECmd and AmcacheParser.

> Run phases 2 to 4 only inside a disposable VM. Phase 3 creates an administrator account and clears the Security log.

## What is in this repository

- `report/`: the investigation report
- `scripts/`: one script per phase
- `evidence/`: the Security log, the planted script, the scheduled task, and the hash manifests
- `analysis/key-events.csv`: the full incident timeline, built from all the logs

The registry hives are left out because they contain password hashes. The other logs and raw tool output are left out because of their size and the machine details in them. The passwords in the scripts are throwaway ones, used only in this VM.

## Lessons learned

- **Turn logging on before you need it.** By default, Windows would not have recorded the full command lines or script text.
- **Clearing a log leaves a trace.** It creates event 1102, and Sysmon keeps its own separate record.
- **Sort by record number as well as time.** Sorting by time alone would have hidden the main finding.
- **Locked files can fail silently.** `NTUSER.DAT` and `Amcache.hve` can't be copied normally while Windows is running, so the collection script exports the first and reads the second from a shadow copy.
- **Next time:** capture memory, and send logs to a second machine so they can't be cleared locally.

---

Built with help from Claude Code, an AI coding assistant.
