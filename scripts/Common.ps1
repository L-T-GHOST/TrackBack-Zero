# Shared by the TrackBack Zero setup scripts.
$ServiceName    = 'TrackBackZero'
$ServiceAccount = 'NT SERVICE\TrackBackZero'
$InstallDir     = Join-Path $env:ProgramFiles 'TrackBackZero'
$Root           = Join-Path $env:ProgramData 'TrackBackZero'
$StateFile      = Join-Path $Root 'setup\state.json'
$Database       = Join-Path $Root 'data\evidence.db'
$Tool           = Join-Path $InstallDir 'TrackBackZero.Setup.exe'
$FileSystemAudit      = '{0CCE921D-69AE-11D9-BED3-505054503030}'
$ProcessCreationAudit = '{0CCE922B-69AE-11D9-BED3-505054503030}'
$CmdLineKey     = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$CmdLineName    = 'ProcessCreationIncludeCmdLine_Enabled'

function Invoke-Native([string]$File, [string[]]$Arguments) {
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$File failed with exit code $LASTEXITCODE." }
}

function Get-AuditValue([string]$Guid) {
    # Numeric setting (bit 1 = success), read from the backup CSV so the display language does not matter.
    $tmp = Join-Path $env:TEMP ('tbz-audit-{0}.csv' -f [guid]::NewGuid())
    try {
        Invoke-Native auditpol.exe @('/backup', "/file:$tmp") | Out-Null
        $line = Get-Content -LiteralPath $tmp | Where-Object { $_ -like "*$Guid*" } | Select-Object -First 1
        if (-not $line) { throw "Audit setting $Guid not found." }
        return [int]($line.Split(',')[-1])
    }
    finally { Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue }
}

function Restore-Audit([string]$Guid, [int]$Prior) {
    if ($Prior -band 1) { return }          # success auditing was already on: setup changed nothing
    $current = Get-AuditValue $Guid
    if ($current -eq $Prior) { return }     # not changed yet, or already reverted
    if ($current -eq ($Prior -bor 1)) { Invoke-Native auditpol.exe @('/set', "/subcategory:$Guid", '/success:disable') | Out-Null }
    else { Write-Warning "Audit setting $Guid was changed by something else (value $current). Left as is." }
}

function Save-State($State) { $State | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $StateFile -Encoding UTF8 }
function Read-State { Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json }

function New-DecoyAuditRule {
    $everyone = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
    New-Object System.Security.AccessControl.FileSystemAuditRule($everyone, 'ReadData', 'Success')
}

function Get-EventLogReadersName {
    $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-573')
    $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
}

function Protect-Folder([string]$Path) {
    Invoke-Native icacls.exe @($Path, '/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F') | Out-Null
    Invoke-Native icacls.exe @($Path, '/setowner', '*S-1-5-32-544') | Out-Null
}

function Confirm-Plan([string[]]$Lines) {
    Write-Host 'Planned changes:'
    $Lines | ForEach-Object { Write-Host "  - $_" }
    return (Read-Host 'Type YES to apply') -ceq 'YES'
}

# Detects damaged or altered files. It is not a signature: whoever can change the files can change the list.
function Test-PackageHashes([string]$Folder) {
    $list = Join-Path $Folder 'SHA256SUMS.txt'
    if (-not (Test-Path -LiteralPath $list)) { Write-Warning 'No hash list: the files cannot be checked.'; return }
    foreach ($line in Get-Content -LiteralPath $list) {
        $hash, $name = $line -split '  ', 2
        if ((Get-FileHash -LiteralPath (Join-Path $Folder $name)).Hash -ne $hash) { throw "$name does not match the hash list." }
    }
}
