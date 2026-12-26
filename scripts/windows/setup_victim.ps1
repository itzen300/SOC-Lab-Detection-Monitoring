<#
.SYNOPSIS
  Prepare a DISPOSABLE Windows VM as the monitored victim: logging, Sysmon,
  Wazuh agent, Atomic Red Team.

.DESCRIPTION
  Run elevated, once, inside the lab VM only. Take a snapshot when it finishes.
  By default it adds a Microsoft Defender exclusion for C:\AtomicRedTeam so test
  payloads are not deleted before they run. That weakens the VM on purpose;
  never run this on a machine you care about. Use -SkipDefenderExclusion to opt out.

.PARAMETER ManagerIp
  IP address of the Wazuh manager, reachable from the VM on ports 1514/1515.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ManagerIp,
    [string]$AgentName = $env:COMPUTERNAME,
    [string]$WazuhVersion = "4.14.12",
    [switch]$SkipDefenderExclusion
)

$ErrorActionPreference = "Stop"
$work = Join-Path $env:TEMP "soc-lab-setup"
New-Item -ItemType Directory -Force -Path $work | Out-Null

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell."
}

Write-Host "[1/5] Enabling process-creation auditing and PowerShell script block logging"
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable | Out-Null
$audit = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
New-Item -Path $audit -Force | Out-Null
Set-ItemProperty -Path $audit -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
$sbl = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $sbl -Force | Out-Null
Set-ItemProperty -Path $sbl -Name EnableScriptBlockLogging -Value 1 -Type DWord

Write-Host "[2/5] Installing Sysmon with the SwiftOnSecurity configuration"
$zip = Join-Path $work "Sysmon.zip"
Invoke-WebRequest -UseBasicParsing -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $zip
Expand-Archive -Path $zip -DestinationPath $work -Force
$cfg = Join-Path $work "sysmonconfig.xml"
Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile $cfg
$sysmon = Join-Path $work "Sysmon64.exe"
if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
    & $sysmon -accepteula -c $cfg | Out-Null
} else {
    & $sysmon -accepteula -i $cfg | Out-Null
}

Write-Host "[3/5] Installing Wazuh agent $WazuhVersion (manager $ManagerIp, name $AgentName)"
$msi = Join-Path $work "wazuh-agent.msi"
Invoke-WebRequest -UseBasicParsing -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion-1.msi" -OutFile $msi
Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=`"$ManagerIp`" WAZUH_AGENT_NAME=`"$AgentName`""

$conf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
$text = Get-Content -Raw -Path $conf
$channels = @("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational")
$block = ""
foreach ($ch in $channels) {
    if ($text -notmatch [regex]::Escape($ch)) {
        $block += "  <localfile>`r`n    <location>$ch</location>`r`n    <log_format>eventchannel</log_format>`r`n  </localfile>`r`n"
    }
}
if ($block) {
    $idx = $text.LastIndexOf("</ossec_config>")
    $text = $text.Insert($idx, $block)
    Set-Content -Path $conf -Value $text -Encoding UTF8
}
Restart-Service -Name WazuhSvc -ErrorAction SilentlyContinue
if ((Get-Service -Name WazuhSvc).Status -ne "Running") { Start-Service -Name WazuhSvc }

Write-Host "[4/5] Installing Invoke-AtomicRedTeam and the atomics folder"
$installer = Join-Path $work "install-atomicredteam.ps1"
Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1" -OutFile $installer
. $installer
Install-AtomicRedTeam -getAtomics -Force

if (-not $SkipDefenderExclusion) {
    Write-Host "[5/5] Adding Defender exclusion for C:\AtomicRedTeam (lab VM only)"
    Add-MpPreference -ExclusionPath "C:\AtomicRedTeam"
} else {
    Write-Host "[5/5] Skipped Defender exclusion; some payloads may be quarantined"
}

Write-Host ""
Write-Host "Done. Next: confirm the agent shows 'Active' in the Wazuh dashboard, then take a VM snapshot."
Write-Host "Keep the VM clock synced to the host: timestamps in runs.csv come from this VM."
