#Requires -RunAsAdministrator
# Step 1 of 3: install the service and set audit policy. Prototype: use a Windows 11 test VM.
param(
    [Parameter(Mandatory)][string]$Source,   # folder produced by 'dotnet publish'
    [switch]$EnableCommandLine               # off by default: records every command line in the Security log
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')

$build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
if ($build -lt 22000 -or -not [Environment]::Is64BitOperatingSystem) { throw 'Windows 11 64-bit is required.' }
if ((Get-PSDrive $env:SystemDrive.TrimEnd(':')).Free -lt 500MB) { throw 'At least 500 MB of free space is required.' }
foreach ($file in 'TrackBackZero.Service.exe', 'TrackBackZero.Setup.exe') {
    if (-not (Test-Path -LiteralPath (Join-Path $Source $file))) { throw "$file is not in $Source." }
}
Test-PackageHashes $Source
if ((Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $StateFile) -or
    (Test-Path -LiteralPath $InstallDir)) { throw 'An installation already exists. Run Uninstall-TrackBackZero.ps1 first.' }
if (Test-Path -LiteralPath $Root) {
    $owner = (Get-Acl -LiteralPath $Root).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin 'S-1-5-32-544', 'S-1-5-18') { throw "$Root was not created by an administrator. Inspect it first." }
}

$plan = @(
    "Copy the program to $InstallDir",
    "Create the service '$ServiceName' running as $ServiceAccount and add it to Event Log Readers",
    "Create $Root (evidence, logs, setup record) with restricted permissions",
    'Enable SUCCESS auditing for File System and Process Creation (prior values are recorded)')
if ($EnableCommandLine) { $plan += 'Record process command lines in the Security log (may contain sensitive text)' }
if (-not (Confirm-Plan $plan)) { Write-Host 'Cancelled. Nothing changed.'; return }

$cmdLine = (Get-ItemProperty -Path $CmdLineKey -Name $CmdLineName -ErrorAction SilentlyContinue).$CmdLineName
$state = [ordered]@{
    priorFileSystem = Get-AuditValue $FileSystemAudit
    priorProcessCreation = Get-AuditValue $ProcessCreationAudit
    priorCmdLine = $cmdLine
    setCmdLine = [bool]($EnableCommandLine -and $cmdLine -ne 1)
    decoys = @()
    windowsBuild = $build
    createdUtc = (Get-Date).ToUniversalTime().ToString('o')
}

try {
    foreach ($folder in $Root, "$Root\setup", "$Root\data", "$Root\logs") {
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
    }
    Protect-Folder $Root
    Protect-Folder "$Root\setup"
    Save-State $state                      # recorded before anything outside the data folder changes

    New-Item -ItemType Directory -Path $InstallDir | Out-Null
    Copy-Item -Path (Join-Path $Source '*') -Destination $InstallDir -Recurse

    New-Service -Name $ServiceName -DisplayName 'TrackBack Zero monitoring' -StartupType Automatic `
        -BinaryPathName ('"{0}"' -f (Join-Path $InstallDir 'TrackBackZero.Service.exe')) | Out-Null
    Invoke-Native sc.exe @('config', $ServiceName, 'obj=', $ServiceAccount) | Out-Null
    Invoke-Native sc.exe @('sidtype', $ServiceName, 'unrestricted') | Out-Null
    Invoke-Native sc.exe @('privs', $ServiceName, 'SeChangeNotifyPrivilege/SeImpersonatePrivilege') | Out-Null
    Invoke-Native net.exe @('localgroup', (Get-EventLogReadersName), $ServiceAccount, '/add') | Out-Null

    Invoke-Native icacls.exe @($Root, '/grant', "${ServiceAccount}:(RX)") | Out-Null
    Invoke-Native icacls.exe @($Root, '/grant', "${ServiceAccount}:(OI)(IO)(R)") | Out-Null
    foreach ($folder in "$Root\data", "$Root\logs") {
        Invoke-Native icacls.exe @($folder, '/grant', "${ServiceAccount}:(OI)(CI)M") | Out-Null
    }

    foreach ($guid in $FileSystemAudit, $ProcessCreationAudit) {
        Invoke-Native auditpol.exe @('/set', "/subcategory:$guid", '/success:enable') | Out-Null
    }
    if ($state.setCmdLine) {
        New-Item -Path $CmdLineKey -Force -ErrorAction SilentlyContinue | Out-Null
        Set-ItemProperty -Path $CmdLineKey -Name $CmdLineName -Value 1 -Type DWord
        '{ "CommandLineCaptureEnabled": true }' | Set-Content -LiteralPath "$Root\config.json" -Encoding UTF8
    }
}
catch {
    Write-Warning "Setup failed: $_  Rolling back."
    if (Test-Path -LiteralPath $StateFile) { & (Join-Path $PSScriptRoot 'Uninstall-TrackBackZero.ps1') -Force }
    throw
}

Write-Host "`nStep 1 done. Next, in a NORMAL prompt as the person to be monitored:"
Write-Host "  & '$Tool' create-decoys `"`$env:TEMP\tbz-manifest.json`""
Write-Host 'Then run Enable-Monitoring.ps1 as administrator.'
