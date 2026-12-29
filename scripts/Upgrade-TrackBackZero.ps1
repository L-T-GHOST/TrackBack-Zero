#Requires -RunAsAdministrator
# Replaces the program files of an existing install. Audit settings and decoys are not touched.
param([Parameter(Mandatory)][string]$Source)     # folder produced by 'dotnet publish' or New-Package.ps1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')

if (-not (Test-Path -LiteralPath $StateFile)) { throw 'No installation found. Use Setup-TrackBackZero.ps1.' }
foreach ($file in 'TrackBackZero.Service.exe', 'TrackBackZero.Setup.exe') {
    if (-not (Test-Path -LiteralPath (Join-Path $Source $file))) { throw "$file is not in $Source." }
}
Test-PackageHashes $Source

if (-not (Confirm-Plan @('Close the TrackBack Zero app first', 'Stop the service (reads made meanwhile are NOT recorded)',
    'Back up the program files and the database', 'Install the new files and start the service',
    'Put the old files and database back if it does not stay running'))) { Write-Host 'Cancelled.'; return }

$backup = Join-Path $Root ('setup\backup-{0:yyyyMMdd-HHmmss}' -f (Get-Date))
Stop-Service -Name $ServiceName -Force
(Get-Service -Name $ServiceName).WaitForStatus('Stopped', '00:00:30')
try {
    New-Item -ItemType Directory -Path "$backup\program", "$backup\data" -Force | Out-Null
    Copy-Item -Path "$InstallDir\*" -Destination "$backup\program" -Recurse
    foreach ($file in Get-ChildItem -LiteralPath "$Root\data" -File -Filter 'evidence.db*') {
        Copy-Item -LiteralPath $file.FullName -Destination "$backup\data"
        if ((Get-FileHash -LiteralPath $file.FullName).Hash -ne (Get-FileHash -LiteralPath "$backup\data\$($file.Name)").Hash) {
            throw "Backup of $($file.Name) did not verify."
        }
    }
}
catch {
    Start-Service -Name $ServiceName         # nothing was changed yet
    throw
}

try {
    Remove-Item -Path "$InstallDir\*" -Recurse -Force
    Copy-Item -Path (Join-Path $Source '*') -Destination $InstallDir -Recurse
    Invoke-Native sc.exe @('privs', $ServiceName, 'SeChangeNotifyPrivilege/SeImpersonatePrivilege') | Out-Null
    Start-Service -Name $ServiceName
    Start-Sleep -Seconds 20                  # long enough for migration and start-up failures to show
    if ((Get-Service -Name $ServiceName).Status -ne 'Running') { throw 'The service did not stay running.' }
    Invoke-Native $Tool @('verify', $Database) | Out-Null
}
catch {
    Write-Warning "Upgrade failed: $_  Restoring the previous version."
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    Remove-Item -Path "$InstallDir\*" -Recurse -Force
    Copy-Item -Path "$backup\program\*" -Destination $InstallDir -Recurse
    Remove-Item -Path "$Root\data\evidence.db*" -Force
    Copy-Item -Path "$backup\data\*" -Destination "$Root\data"
    Start-Service -Name $ServiceName
    throw
}
Write-Host "Upgraded. Open the app and check that monitoring is active. Backup: $backup"
