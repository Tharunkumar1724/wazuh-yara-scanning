param([switch]$AddDefenderExclusion)
$ErrorActionPreference = 'Stop'
$src  = $PSScriptRoot
$root = 'C:\Program Files (x86)\ossec-agent'
if (-not (Test-Path $root)) { throw 'Wazuh agent not found' }
$dir = "$root\yara"
New-Item -ItemType Directory -Force -Path $dir, "$dir\work" | Out-Null
Copy-Item "$src\yara64.exe","$src\yarac64.exe","$src\yara_scan.ps1","$src\yara_fim.ps1" $dir -Force
Copy-Item "$src\yara_fim.cmd" "$root\active-response\bin\" -Force
if ($AddDefenderExclusion) { Add-MpPreference -ExclusionPath "$root\shared","$dir" }

$base = "-NoProfile -ExecutionPolicy Bypass -File `"$dir\yara_scan.ps1`""
$set  = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 4) -MultipleInstances IgnoreNew
$pr   = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest

$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "$base -Days 2"
$t = New-ScheduledTaskTrigger -Daily -At 2:00AM -RandomDelay (New-TimeSpan -Minutes 30)
Register-ScheduledTask -TaskName 'YARA-Scan-Daily' -Action $a -Trigger $t -Settings $set -Principal $pr -Force | Out-Null

$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $base
$t = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 3:00AM -RandomDelay (New-TimeSpan -Minutes 30)
Register-ScheduledTask -TaskName 'YARA-Scan-Weekly' -Action $a -Trigger $t -Settings $set -Principal $pr -Force | Out-Null

$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "$base -Days 2"
$t = New-ScheduledTaskTrigger -AtStartup
$t.Delay = 'PT10M'
Register-ScheduledTask -TaskName 'YARA-Scan-Boot' -Action $a -Trigger $t -Settings $set -Principal $pr -Force | Out-Null

Restart-Service WazuhSvc
Write-Host 'Installed. Tasks:' ; Get-ScheduledTask -TaskName 'YARA-Scan-*' | Format-Table TaskName, State
