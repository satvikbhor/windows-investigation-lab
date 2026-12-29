<#
  PHASE 4 — Evidence acquisition
  ================================
  Run this INSIDE the Windows VM, as Administrator, immediately after
  Phase 3 — before rebooting or doing anything else that could overwrite
  volatile data (Prefetch, memory, etc. can change the moment you keep using
  the machine).

  WHY THIS ORDER AND THESE ARTIFACTS:
  Real incident response follows "order of volatility" — collect the things
  most likely to change or disappear first. We're skipping live memory
  capture here for simplicity (that needs a separate tool like WinPmem/DumpIt
  run from outside Windows' normal file locks), but we grab everything else
  an analyst would reach for first:
    - Event logs       -> the primary narrative of "what happened when"
    - Registry hives    -> persistence mechanisms, installed software, USB history
    - Prefetch          -> proof a program was executed, and how many times
    - Amcache           -> proof a program existed on disk, with hashes & paths
    - Scheduled tasks / local users / autoruns -> live-state cross-check

  Every collected file gets SHA-256 hashed into a manifest. This is the
  forensic "chain of custody" principle: if you can't prove a file wasn't
  altered after collection, your findings aren't credible.
#>

$ErrorActionPreference = "Stop"
$evidenceRoot = "C:\Evidence"
New-Item -ItemType Directory -Force -Path $evidenceRoot | Out-Null
$manifestPath = Join-Path $evidenceRoot "manifest.csv"
$manifest = @()

function Collect-File {
    param($SourcePath, $DestSubfolder)
    if (-not (Test-Path $SourcePath)) { Write-Warning "Not found, skipping: $SourcePath"; return }
    $destDir = Join-Path $evidenceRoot $DestSubfolder
    New-Item -ItemType Directory -Force -Path $destDir | Out-Null
    Copy-Item -Path $SourcePath -Destination $destDir -Force -ErrorAction SilentlyContinue
    Get-ChildItem $destDir -Recurse -File | ForEach-Object {
        $hash = Get-FileHash $_.FullName -Algorithm SHA256
        $script:manifest += [PSCustomObject]@{
            OriginalPath = $SourcePath
            CollectedPath = $_.FullName
            SHA256 = $hash.Hash
            CollectedAt = (Get-Date -Format "o")
        }
    }
}

Write-Host "[1/5] Exporting event logs..."
$logs = @("Security", "System", "Application", "Microsoft-Windows-Sysmon/Operational", "Windows PowerShell", "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-TaskScheduler/Operational")
$logDir = Join-Path $evidenceRoot "EventLogs"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
foreach ($log in $logs) {
    $safeName = $log -replace '[\\/]', '-'
    $outFile = Join-Path $logDir "$safeName.evtx"
    wevtutil epl $log $outFile 2>$null
    if (Test-Path $outFile) {
        $hash = Get-FileHash $outFile -Algorithm SHA256
        $manifest += [PSCustomObject]@{ OriginalPath = $log; CollectedPath = $outFile; SHA256 = $hash.Hash; CollectedAt = (Get-Date -Format "o") }
    }
}

Write-Host "[2/5] Saving registry hives..."
$regDir = Join-Path $evidenceRoot "Registry"
New-Item -ItemType Directory -Force -Path $regDir | Out-Null
reg save HKLM\SYSTEM "$regDir\SYSTEM.hiv" /y | Out-Null
reg save HKLM\SOFTWARE "$regDir\SOFTWARE.hiv" /y | Out-Null
reg save HKLM\SAM "$regDir\SAM.hiv" /y | Out-Null
# NTUSER.DAT is locked while the user is logged on, so export it as a loaded hive.
reg save HKCU "$regDir\NTUSER.DAT" /y | Out-Null
Get-ChildItem $regDir -File | ForEach-Object {
    $hash = Get-FileHash $_.FullName -Algorithm SHA256
    $manifest += [PSCustomObject]@{ OriginalPath = $_.Name; CollectedPath = $_.FullName; SHA256 = $hash.Hash; CollectedAt = (Get-Date -Format "o") }
}

Write-Host "[3/5] Copying Prefetch and Amcache..."
Collect-File "C:\Windows\Prefetch\*.pf" "Prefetch"
# Amcache is always locked, so copy it from a Volume Shadow Copy.
$amcacheDir = Join-Path $evidenceRoot "Amcache"
New-Item -ItemType Directory -Force -Path $amcacheDir | Out-Null
foreach ($name in "Amcache.hve", "Amcache.hve.LOG1", "Amcache.hve.LOG2") {
    $source = "C:\Windows\AppCompat\Programs\$name"
    $dest = Join-Path $amcacheDir $name
    esentutl /y /vss $source /d $dest | Out-Null
    if (-not (Test-Path $dest)) { Write-Warning "Could not collect $source"; continue }
    $manifest += [PSCustomObject]@{ OriginalPath = $source; CollectedPath = $dest; SHA256 = (Get-FileHash $dest -Algorithm SHA256).Hash; CollectedAt = (Get-Date -Format "o") }
}

# The persistence files themselves: what the Run key and scheduled task point to.
Collect-File "$env:APPDATA\Microsoft\Windows\svchost_update.ps1" "Payload"
Collect-File "C:\Windows\System32\Tasks\MicrosoftEdgeUpdateTaskMachine" "TaskDefinition"

Write-Host "[4/5] Recording live system state..."
$liveDir = Join-Path $evidenceRoot "LiveState"
New-Item -ItemType Directory -Force -Path $liveDir | Out-Null
Get-LocalUser | Out-File "$liveDir\local-users.txt"
Get-ScheduledTask | Where-Object {$_.TaskPath -notlike "\Microsoft*"} | Out-File "$liveDir\scheduled-tasks.txt"
Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue | Out-File "$liveDir\run-keys-hkcu.txt"
Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue | Out-File "$liveDir\run-keys-hklm.txt"
Get-ChildItem $liveDir -File | ForEach-Object {
    $hash = Get-FileHash $_.FullName -Algorithm SHA256
    $manifest += [PSCustomObject]@{ OriginalPath = "(live query)"; CollectedPath = $_.FullName; SHA256 = $hash.Hash; CollectedAt = (Get-Date -Format "o") }
}

Write-Host "[5/5] Writing evidence manifest..."
$manifest | Export-Csv -Path $manifestPath -NoTypeInformation
Write-Host ""
Write-Host "Done. Evidence is in $evidenceRoot - copy this whole folder OUT of the VM"
Write-Host "(shared folder or VBoxManage copyfrom) to the host's evidence/ folder for Phase 5."
