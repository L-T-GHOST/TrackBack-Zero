#Requires -RunAsAdministrator
# Step 3 of 3: register the decoys, audit reads of exactly those files, start the service.
param(
    [Parameter(Mandatory)][string]$Manifest,
    [Parameter(Mandatory)][string]$UserProfile
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')

if (-not (Test-Path -LiteralPath $StateFile)) { throw 'Run Setup-TrackBackZero.ps1 first.' }
$UserProfile = (Resolve-Path -LiteralPath $UserProfile).ProviderPath.TrimEnd('\')
$profiles = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' |
    ForEach-Object { (Get-ItemProperty $_.PSPath).ProfileImagePath }
if ($profiles -notcontains $UserProfile) { throw "$UserProfile is not a user profile on this computer." }
$state = Read-State
if (@($state.decoys).Count -gt 0) { throw 'Decoys are already registered.' }

if (-not (Confirm-Plan @("Register the decoys listed in $Manifest",
    "Add one audit rule (Everyone, ReadData, Success) to each of those files only",
    "Let $ServiceAccount read those files to detect changes", 'Start the service'))) { Write-Host 'Cancelled.'; return }

# A bad manifest or wrong profile stops here: nothing has changed, so nothing is rolled back.
$paths = @(& $Tool register $Manifest $UserProfile $Database)
if ($LASTEXITCODE -ne 0 -or $paths.Count -eq 0) { throw 'Registration failed. Nothing was changed.' }
try {
    $state.decoys = $paths                 # recorded before the files are changed
    Save-State $state

    foreach ($path in $paths) {
        if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Link: $path" }
        $acl = Get-Acl -LiteralPath $path -Audit
        $acl.AddAuditRule((New-DecoyAuditRule))
        Set-Acl -LiteralPath $path -AclObject $acl
        Invoke-Native icacls.exe @($path, '/grant', "${ServiceAccount}:(R)") | Out-Null
    }
    $paths | ForEach-Object { Split-Path $_ -Parent } | Sort-Object -Unique | ForEach-Object {
        Invoke-Native icacls.exe @($_, '/grant', "${ServiceAccount}:(RX)") | Out-Null
    }
    & $Tool verify $Database
    if ($LASTEXITCODE -ne 0) { throw 'A decoy did not verify.' }
    # Only this user may connect to the service from the interface.
    $sid = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' |
        Where-Object { (Get-ItemProperty $_.PSPath).ProfileImagePath -eq $UserProfile } |
        Select-Object -First 1 -ExpandProperty PSChildName
    $configFile = Join-Path $Root 'config.json'
    $config = if (Test-Path -LiteralPath $configFile) { Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json } else { [pscustomobject]@{} }
    $config | Add-Member -NotePropertyName AllowedUserSid -NotePropertyValue $sid -Force
    $config | Add-Member -NotePropertyName UserProfileDirectory -NotePropertyValue $UserProfile -Force
    $config | ConvertTo-Json | Set-Content -LiteralPath $configFile -Encoding utf8
    Start-Service -Name $ServiceName
}
catch {
    Write-Warning "Failed: $_  Rolling back the whole installation."
    & (Join-Path $PSScriptRoot 'Uninstall-TrackBackZero.ps1') -Force
    throw
}
Write-Host "Service started. Open the TrackBack Zero app as $UserProfile to see alerts."
