<#
.SYNOPSIS
  Run the selected Atomic Red Team tests one at a time and record UTC start/end
  times to a CSV that tools/evaluate.py reads.

.DESCRIPTION
  Run elevated, inside the disposable lab VM only. Tests are selected by GUID
  from data/techniques.csv, so a renumbered upstream catalog cannot change what runs.
  Tests flagged destructive=yes are skipped unless -IncludeDestructive is given.
  Take a VM snapshot first and revert after destructive tests.

  Note for -Path : Fix run_automics defaults paths on Windows Powershell 5.1

.PARAMETER PauseSeconds
  Quiet gap between tests. Keep it larger than the evaluator's --grace window
  (default 120 s) so one test's alerts are never credited to the next.
#>
[CmdletBinding()]
param(
    [string]$Techniques = (Join-Path $PSScriptRoot "..\..\data\techniques.csv"),
    [string]$Out = (Join-Path $PSScriptRoot "..\..\data\runs.csv"),
    [string]$AgentName = $env:COMPUTERNAME,
    [string]$Module = "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1",
    [int]$PauseSeconds = 150,
    [switch]$IncludeDestructive,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $Module)) {
    throw "Invoke-AtomicRedTeam not found at $Module. Run setup_victim.ps1 first."
}
Import-Module $Module -Force

if (Test-Path $Out) {
    throw "$Out already exists. Move or delete it so runs from different sessions are not mixed."
}

function Get-UtcStamp { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ") }

$rows = Import-Csv -Path $Techniques
$i = 0
foreach ($row in $rows) {
    $i++
    if ($row.destructive -eq "yes" -and -not $IncludeDestructive) {
        Write-Host ("[{0}/{1}] SKIP (destructive) {2} {3}" -f $i, $rows.Count, $row.technique, $row.test_name)
        continue
    }
    Write-Host ("[{0}/{1}] {2} {3}" -f $i, $rows.Count, $row.technique, $row.test_name)
    if ($DryRun) { continue }

    $status = "ok"
    $start = Get-UtcStamp
    try {
        Invoke-AtomicTest $row.technique -TestGuids $row.test_guid -GetPrereqs | Out-Null
        $start = Get-UtcStamp   # measure from the moment the test itself begins
        Invoke-AtomicTest $row.technique -TestGuids $row.test_guid -TimeoutSeconds 120 -Force | Out-Null
    } catch {
        $status = "error: " + $_.Exception.Message.Replace(",", ";").Replace("`r", " ").Replace("`n", " ")
        Write-Warning $status
    }
    $end = Get-UtcStamp

    try {
        Invoke-AtomicTest $row.technique -TestGuids $row.test_guid -Cleanup | Out-Null
    } catch {
        Write-Warning ("cleanup failed for {0}: {1}" -f $row.technique, $_.Exception.Message)
    }

    [pscustomobject]@{
        run_id      = $i
        technique   = $row.technique
        test_name   = $row.test_name
        start_utc   = $start
        end_utc     = $end
        exit_status = $status
        host        = $AgentName
    } | Export-Csv -Path $Out -Append -NoTypeInformation -Encoding UTF8

    Start-Sleep -Seconds $PauseSeconds
}
Write-Host "Finished. Copy $Out to the host's data/ folder, then run tools/evaluate.py coverage."
