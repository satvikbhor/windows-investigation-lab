<#
  PHASE 2 — Instrument the victim VM
  ===================================
  Run this INSIDE the Windows VM (never on your real host), as Administrator.

  WHY THIS PHASE EXISTS:
  Out of the box, Windows' built-in Security event log captures very little of
  what a DFIR analyst actually needs (it logs logons, not "this process spawned
  that process" or "this registry key changed"). Sysmon (System Monitor, a free
  Microsoft Sysinternals tool) fills that gap: it logs process creation with
  full command lines, network connections, file creation, registry changes,
  and more — the exact things an incident investigation lives or dies on.

  We pair it with the "SwiftOnSecurity" config, a widely-used, battle-tested
  Sysmon configuration that filters out noisy/irrelevant events and keeps the
  signal that matters. Writing a logging config from scratch is a project in
  itself; reusing a trusted community baseline is the normal, sane approach.

  After this script runs, we take a VirtualBox SNAPSHOT of the VM. That
  snapshot becomes our "known-clean" baseline — the state we compare against
  after Phase 3's simulated incident, and the state we can always roll back to.
#>

$ErrorActionPreference = "Stop"

# Sysmon.zip and sysmonconfig.xml were already staged on the host at
# D:\WILR-Lab\Tools — copy them into the VM (via shared folder or drag-drop
# through the VirtualBox window) to C:\Tools before running this script.

$toolsDir = "C:\Tools"
$sysmonZip = Join-Path $toolsDir "Sysmon.zip"
$configPath = Join-Path $toolsDir "sysmonconfig.xml"
$extractDir = Join-Path $toolsDir "Sysmon"

Write-Host "[1/3] Extracting Sysmon..."
Expand-Archive -Path $sysmonZip -DestinationPath $extractDir -Force

Write-Host "[2/3] Installing Sysmon with the SwiftOnSecurity config..."
# -accepteula: non-interactive install (no GUI prompt)
# -i <config>: install using the given XML config instead of defaults
& "$extractDir\Sysmon64.exe" -accepteula -i $configPath
if ($LASTEXITCODE -ne 0) { throw "Sysmon install failed with exit code $LASTEXITCODE" }

Write-Host "[3/3] Enabling extra Windows audit logging Sysmon doesn't cover..."
# PowerShell script block logging: captures the actual code run in PowerShell,
# including deobfuscated/decoded commands — critical because attackers (and
# our own simulated incident in Phase 3) often use PowerShell.
$plPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $plPath -Force | Out-Null
Set-ItemProperty -Path $plPath -Name "EnableScriptBlockLogging" -Value 1

# Process creation command-line auditing: makes sure full command lines show
# up in the Security log (Event ID 4688), as a second source alongside Sysmon.
$auditPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
New-Item -Path $auditPath -Force | Out-Null
Set-ItemProperty -Path $auditPath -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1
# The setting above only adds detail to 4688 events; this turns the events on.
# (The GUID is the "Process Creation" subcategory, the same in every language.)
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable
if ($LASTEXITCODE -ne 0) { throw "auditpol failed" }

# Task Scheduler's own history log is off by default; Phase 3 creates a task.
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true
if ($LASTEXITCODE -ne 0) { throw "Could not enable the Task Scheduler log" }

Write-Host ""
Write-Host "Done. Verify with: Get-Service Sysmon64"
Write-Host "Next step: shut down the VM and take a VirtualBox snapshot named 'clean-instrumented'."
