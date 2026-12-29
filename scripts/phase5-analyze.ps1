<#
  PHASE 5 - Analyze the evidence
  ==============================
  Run this on the HOST. It only reads the evidence, never changes it.

  1. Checks every collected file against the SHA-256 manifest.
  2. Builds one timeline of the incident from four separate logs.
  3. Looks for events that survived the log clear: their record number is
     higher than event 1102's, but their timestamp is earlier.

  The public repository holds only part of the evidence, so missing files are
  counted and skipped.
#>
param(
    [string]$EvidenceDir = (Join-Path $PSScriptRoot "..\evidence"),
    [string]$OutFile = (Join-Path $PSScriptRoot "..\analysis\key-events.csv")
)

$ErrorActionPreference = "Stop"
$EvidenceDir = (Resolve-Path $EvidenceDir).Path
$logDir = Join-Path $EvidenceDir "EventLogs"

Write-Host "[1/3] Checking evidence hashes..."
$ok = 0; $missing = 0; $changed = @()
foreach ($row in Import-Csv (Join-Path $EvidenceDir "manifest.csv")) {
    $path = Join-Path $EvidenceDir ($row.CollectedPath -replace '^C:\\Evidence\\', '')
    if (-not (Test-Path $path)) { $missing++; continue }
    if ((Get-FileHash $path -Algorithm SHA256).Hash -eq $row.SHA256) { $ok++ } else { $changed += $path }
}
Write-Host "      $ok match, $($changed.Count) changed, $missing not present"
if ($changed) { throw "Evidence has been altered: $($changed -join ', ')" }

Write-Host "[2/3] Building the timeline..."
$indicators = "svchost_update|WindowsUpdateHelper|MicrosoftEdgeUpdateTaskMachine<|MicrosoftEdgeUpdateTaskMachine$|svc_helpdesk|phase3-incident|cl Security"
$sources = @(
    @{ File = "Microsoft-Windows-Sysmon-Operational.evtx"; Ids = 1, 11, 13; Filter = $indicators }
    @{ File = "Microsoft-Windows-TaskScheduler-Operational.evtx"; Ids = 106, 200; Filter = $indicators }
    @{ File = "Microsoft-Windows-PowerShell-Operational.evtx"; Ids = 4104; Filter = "svc_helpdesk" }
    @{ File = "Security.evtx"; Ids = 1102, 4720, 4722, 4724, 4732, 4688; Filter = $null }
)
$detailFields = "CommandLine", "TargetObject", "TargetFilename", "TaskName", "TargetUserName"

$timeline = foreach ($source in $sources) {
    $path = Join-Path $logDir $source.File
    if (-not (Test-Path $path)) { Write-Warning "Skipping, not present: $($source.File)"; continue }
    foreach ($event in Get-WinEvent -FilterHashtable @{ Path = $path; Id = $source.Ids }) {
        $xmlText = $event.ToXml()
        if ($source.Filter -and $xmlText -notmatch $source.Filter) { continue }
        $data = @{}
        foreach ($item in ([xml]$xmlText).Event.EventData.Data) { if ($item.Name) { $data[$item.Name] = $item.'#text' } }
        $detail = $detailFields | ForEach-Object { $data[$_] } | Where-Object { $_ } | Select-Object -First 1
        if ($event.Id -eq 1102) { $detail = "Security log cleared" }
        if ($event.Id -eq 4104) { $detail = "Script text recorded" }
        [PSCustomObject]@{
            TimeUtc  = $event.TimeCreated.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss.fff")
            Log      = $source.File -replace '\.evtx$', ''
            EventId  = $event.Id
            RecordId = $event.RecordId
            Detail   = $detail
        }
    }
}
New-Item -ItemType Directory -Force -Path (Split-Path $OutFile) | Out-Null
$timeline = $timeline | Sort-Object TimeUtc, RecordId
$timeline | Export-Csv $OutFile -NoTypeInformation -Encoding UTF8
$timeline | Format-Table TimeUtc, EventId, RecordId, Detail -AutoSize | Out-String -Width 200 | Write-Host

Write-Host "[3/3] Looking for events that survived the log clear..."
$security = Get-WinEvent -Path (Join-Path $logDir "Security.evtx")
$clear = $security | Where-Object Id -eq 1102 | Select-Object -First 1
if (-not $clear) { Write-Host "      No log clear found."; exit 0 }
$survivors = @($security | Where-Object { $_.RecordId -gt $clear.RecordId -and $_.TimeCreated -lt $clear.TimeCreated } | Sort-Object RecordId)
Write-Host "      Log cleared at record $($clear.RecordId). $($survivors.Count) earlier events survived:"
$survivors | ForEach-Object { Write-Host ("      record {0}  event {1}  {2:N0} ms before the clear" -f $_.RecordId, $_.Id, ($clear.TimeCreated - $_.TimeCreated).TotalMilliseconds) }
