<#  Remove an ITCenteral server install from Windows (scheduled task / service, firewall rule).
      .\uninstall.ps1                 remove it and KEEP your data
      .\uninstall.ps1 -PurgeData      also delete ALL data (database, users, credentials, keys, certificates, backups held here,
                                      uploads, logs, settings) so the next install starts from scratch
      -Yes                            skip the confirmation question
    The desktop app has its own uninstaller (Settings > Apps) that asks the same question. #>
param([switch]$PurgeData, [switch]$Yes)
$ErrorActionPreference = 'Continue'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Error 'Run this in an elevated PowerShell.'; exit 1 }
if ($PurgeData -and -not $Yes) { if ((Read-Host 'Delete ALL ITCenteral data? This cannot be undone. Type DELETE to continue') -ne 'DELETE') { 'Cancelled.'; exit 1 } }
Get-ScheduledTask -TaskName 'ITCenteral*' -ErrorAction SilentlyContinue | ForEach-Object { Stop-ScheduledTask -InputObject $_ -ErrorAction SilentlyContinue; Unregister-ScheduledTask -InputObject $_ -Confirm:$false }
Get-Service -Name 'ITCenteral*' -ErrorAction SilentlyContinue | ForEach-Object { Stop-Service $_ -Force; & sc.exe delete $_.Name | Out-Null }
Get-NetFirewallRule -DisplayName 'ITCenteral*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
'Service, scheduled task and firewall rule removed.'
if ($PurgeData) {
  $dirs = @("$env:ProgramData\ITCenteral", "$env:USERPROFILE\.itcenteral", "$env:APPDATA\ITCenteral", "$env:LOCALAPPDATA\ITCenteral")
  Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { $dirs += "$($_.FullName)\.itcenteral"; $dirs += "$($_.FullName)\AppData\Roaming\ITCenteral" }
  $dirs | Select-Object -Unique | Where-Object { Test-Path $_ } | ForEach-Object { Remove-Item $_ -Recurse -Force -ErrorAction SilentlyContinue; "deleted $_" }
  'All ITCenteral data deleted. A new install starts from scratch.'
} else { 'Your data was kept. Re-run with -PurgeData to delete it too.' }
