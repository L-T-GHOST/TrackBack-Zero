#Requires -RunAsAdministrator
# Reverts only what setup changed. Evidence is kept unless -DeleteEvidence is given.
param(
    [switch]$KeepDecoys,
    [switch]$DeleteEvidence,
    [switch]$Force          # used by setup to roll back without a second question
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Common.ps1')

if (-not (Test-Path -LiteralPath $StateFile)) { throw "No setup record at $StateFile. Nothing is reverted." }
$state = Read-State

$plan = @("Stop and remove the service and its Event Log Readers membership",
    'Remove the audit rules from registered decoys',
    'Restore audit settings only where setup changed them and they are unchanged since',
    "Delete $InstallDir")
if ($KeepDecoys) { $plan += 'KEEP the decoy files' } else { $plan += 'Delete decoy files whose content is unchanged' }
if ($DeleteEvidence) { $plan += "DELETE the evidence and logs in $Root (quarantine is always kept)" }
else { $plan += "Keep evidence and logs in $Root" }
if (-not $Force -and -not (Confirm-Plan $plan)) { Write-Host 'Cancelled. Nothing changed.'; return }

$problems = @()
function Step([string]$Name, [scriptblock]$Action) {
    # One failure must not stop the remaining reverts.
    try { & $Action } catch { $script:problems += "${Name}: $_" }
}

if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Step 'stop service' { Stop-Service -Name $ServiceName -Force }
    Step 'group membership' { net.exe localgroup (Get-EventLogReadersName) $ServiceAccount /delete | Out-Null }
}
foreach ($path in @($state.decoys)) {
    if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    Step "audit rule $path" {
        $acl = Get-Acl -LiteralPath $path -Audit
        $acl.RemoveAuditRuleSpecific((New-DecoyAuditRule))
        Set-Acl -LiteralPath $path -AclObject $acl
    }
    Step "permission $path" { Invoke-Native icacls.exe @($path, '/remove', $ServiceAccount) | Out-Null }
}
if (-not $KeepDecoys -and @($state.decoys).Count -gt 0) {
    Step 'decoys' { Invoke-Native $Tool @('remove-decoys', $Database) }
}
foreach ($folder in @($state.decoys) | Where-Object { $_ } | ForEach-Object { Split-Path $_ -Parent } | Sort-Object -Unique) {
    if (Test-Path -LiteralPath $folder) {
        Step "permission $folder" { Invoke-Native icacls.exe @($folder, '/remove', $ServiceAccount) | Out-Null }
    }
}
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Step 'remove service' { Invoke-Native sc.exe @('delete', $ServiceName) | Out-Null }
}
Step 'File System auditing' { Restore-Audit $FileSystemAudit $state.priorFileSystem }
Step 'Process Creation auditing' { Restore-Audit $ProcessCreationAudit $state.priorProcessCreation }
if ($state.setCmdLine) {
    Step 'command-line recording' {
        $now = (Get-ItemProperty -Path $CmdLineKey -Name $CmdLineName -ErrorAction SilentlyContinue).$CmdLineName
        if ($now -eq 1) {
            if ($null -eq $state.priorCmdLine) { Remove-ItemProperty -Path $CmdLineKey -Name $CmdLineName }
            else { Set-ItemProperty -Path $CmdLineKey -Name $CmdLineName -Value $state.priorCmdLine -Type DWord }
        }
    }
}
Step 'program files' { if (Test-Path -LiteralPath $InstallDir) { Remove-Item -LiteralPath $InstallDir -Recurse -Force } }
Step 'configuration' { Remove-Item -LiteralPath "$Root\config.json" -ErrorAction SilentlyContinue }

if ($problems.Count -gt 0) {
    Write-Warning 'Some items could not be reverted. The setup record has been KEPT; fix these and run again:'
    $problems | ForEach-Object { Write-Warning "  $_" }
    exit 1
}
Remove-Item -LiteralPath $StateFile
# Quarantined programs are never deleted by uninstalling. Restore or remove them yourself first.
if ($DeleteEvidence -and (Get-ChildItem -LiteralPath "$Root\data\quarantine" -File -ErrorAction SilentlyContinue)) {
    Write-Warning "Programs are still in $Root\data\quarantine, so the evidence was KEPT. Without it they could not be traced."
}
elseif ($DeleteEvidence) {
    foreach ($folder in "$Root\data", "$Root\logs") {
        if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
    }
}
Write-Host 'Uninstalled.'
