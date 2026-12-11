# Windows PowerShell 5.1 x64, elevated, second test PC only.
# Candidate 0.2.2: Discover/Plan read-only; Trial explicitly authorized.
[CmdletBinding()]
param(
    [ValidateSet('Discover','Plan','Trial')][string]$Mode='Discover',
    [string]$SettingsPath,
    [ValidateRange(10,30)][int]$TrialMinutes=15,
    [switch]$AuthorizeTrial,
    [switch]$ConfirmConsoleAccess,
    [switch]$ConfirmHappProfile,
    [switch]$ConfirmFailOpenRollback
)
Write-Host '******** START: VPNKS-INSTALL-01-DISCOVER-PLAN ********' -ForegroundColor Red
$lock=$null
$held=$false
$policyTouched=$false
$timerVerified=$false
try {
    $ErrorActionPreference='Stop'
    Write-Host ''
    Import-Module (Join-Path $PSScriptRoot 'KillSwitch.ReadOnly.psm1') -Force -ErrorAction Stop
    Assert-KsWindows
    if ($Mode -eq 'Discover') {
        Write-Host '=== READ-ONLY INVENTORY (LOCAL SENSITIVE DATA) ==='
        Get-KsInventory | ConvertTo-Json -Depth 7
        Write-Host 'DISCOVERY_COMPLETED=YES'
        Write-Host 'FIREWALL_CHANGED=NO'
        Write-Host 'TASKS_CHANGED=NO'
        return
    }

    if (-not $PSBoundParameters.ContainsKey('SettingsPath')) {
        $SettingsPath=Join-Path $PSScriptRoot 'settings.local.json'
    }
    if ([string]::IsNullOrWhiteSpace($SettingsPath)) { throw 'SettingsPath cannot be empty' }
    $s=Read-KsSettings $SettingsPath
    Assert-KsHostConfig $s -Expected ON | Format-List
    Assert-KsCleanBaseline
    $plan=@(Get-KsRulePlan $s)
    Write-Host '=== PROPOSED V1.4A-R2 RULES (NOT APPLIED) ==='
    $plan | ConvertTo-Json -Depth 6
    Write-Host 'PROPOSED_PROFILES=Domain,Private,Public;Outbound=Block;LocalMerge=False;LogBlocked=True'
    Write-Host 'READONLY_PLAN_COMPATIBILITY=PASS'
    if ($Mode -eq 'Plan') {
        Write-Host 'VPN_EGRESS_VERIFIED=NO'
        Write-Host 'FIREWALL_CHANGED=NO'
        Write-Host 'TASKS_CHANGED=NO'
        return
    }
    if (-not ($AuthorizeTrial -and $ConfirmConsoleAccess -and $ConfirmHappProfile -and $ConfirmFailOpenRollback)) {
        throw 'Trial requires all four explicit confirmations; no changes made'
    }

    Import-Module (Join-Path $PSScriptRoot 'KillSwitch.Trial.psm1') -Force -ErrorAction Stop
    $lock=New-Object Threading.Mutex($false,'Global\VPNKS-Portable-Installer')
    try { $held=$lock.WaitOne(0) }
    catch [Threading.AbandonedMutexException] {
        $held=$true
        throw 'Previous installer ended unexpectedly; inspect recovery state before any new trial'
    }
    if (-not $held) { throw 'Another installer or recovery operation is active' }

    $timerName='VPNKS-Portable-TrialRollback'
    $probeName='VPNKS-Portable-RecoveryProbe'
    if (@(Get-ScheduledTask | Where-Object { $_.TaskPath -eq '\' -and $_.TaskName -in @($timerName,$probeName) }).Count -ne 0) {
        throw 'Existing portable recovery task; do not overwrite or remove automatically'
    }
    Assert-KsCleanBaseline
    $null=Assert-KsHostConfig $s -Expected ON
    Assert-KsVpnConnectivity $s

    Write-Host '=== BACKUP (LOCAL SENSITIVE DATA) ==='
    $dir=New-KsRecoveryDirectory
    Write-Host "RECOVERY_DIRECTORY=$dir"
    $backup=Join-Path $dir 'firewall-before.wfw'
    & "$env:SystemRoot\System32\netsh.exe" advfirewall export "$backup"
    if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $backup).Length -le 0) { throw 'WFW export failed' }
    $backupHash=(Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash
    $gp=Join-Path $env:SystemRoot 'System32\GroupPolicy'
    if (Test-Path -LiteralPath $gp) {
        Copy-Item -LiteralPath $gp -Destination (Join-Path $dir 'GroupPolicy-before') -Recurse -ErrorAction Stop
    } else { Write-Host 'ORIGINAL_GROUP_POLICY_DIRECTORY_ABSENT=YES' }
    $settingsCopy=Join-Path $dir 'settings.local.json'
    [IO.File]::WriteAllText($settingsCopy,(ConvertTo-Json $s -Depth 8))
    [IO.File]::WriteAllText((Join-Path $dir 'rule-plan.json'),(ConvertTo-Json -InputObject $plan -Depth 8))
    [IO.File]::WriteAllText((Join-Path $dir 'baseline.json'),(ConvertTo-Json -InputObject (Get-KsInventory) -Depth 9))
    $settingsHash=(Get-FileHash -LiteralPath $settingsCopy -Algorithm SHA256).Hash
    Write-Host "FIREWALL_BACKUP_SHA256=$backupHash"

    Write-Host '=== SYSTEM RECOVERY REHEARSAL (READ-ONLY BASELINE) ==='
    $probeCode=Get-KsRollbackCode $dir $s.HostName @($plan.Name) -ProbeOnly
    $probeArgs=Register-KsRecoveryTask -Name $probeName -Code $probeCode
    $probeXml=Export-ScheduledTask -TaskName $probeName -TaskPath '\'
    [IO.File]::WriteAllText((Join-Path $dir 'probe-task.xml'),$probeXml)
    $requested=[datetime]::UtcNow
    Start-ScheduledTask -TaskName $probeName -TaskPath '\'
    Wait-KsRecovery $dir $probeName $requested -ProbeOnly
    $null=Assert-KsTaskDefinition $probeName $probeArgs $false
    if ((Export-ScheduledTask -TaskName $probeName -TaskPath '\') -cne $probeXml) { throw 'Probe task definition changed' }
    Unregister-ScheduledTask -TaskName $probeName -TaskPath '\' -Confirm:$false
    Write-Host 'SYSTEM_BASELINE_PROBE=PASS'
    Write-Host 'ACTUAL_MUTATING_ROLLBACK_TEST=NOT_YET_PERFORMED'

    # gpupdate itself can apply unrelated preexisting settings: only in explicitly authorized Trial.
    Invoke-KsGpUpdate
    Assert-KsCleanBaseline
    $null=Assert-KsHostConfig $s -Expected ON

    Write-Host '=== ARM INDEPENDENT TIMED ROLLBACK ==='
    $deadline=(Get-Date).AddMinutes($TrialMinutes)
    $code=Get-KsRollbackCode $dir $s.HostName @($plan.Name)
    $timerArgs=Register-KsRecoveryTask -Name $timerName -Code $code -At $deadline -Timed
    $timerXml=Export-ScheduledTask -TaskName $timerName -TaskPath '\'
    [IO.File]::WriteAllText((Join-Path $dir 'trial-task.xml'),$timerXml)
    $record=[ordered]@{
        SchemaVersion=1; Policy='V1.4A-R2'; HostName=$s.HostName; TaskName=$timerName
        DeadlineUtc=$deadline.ToUniversalTime().ToString('o')
        SettingsSHA256=$settingsHash; BackupSHA256=$backupHash
        TaskXmlSHA256=(Get-FileHash -LiteralPath (Join-Path $dir 'trial-task.xml')).Hash
    }
    [IO.File]::WriteAllText((Join-Path $dir 'trial-record.json'),(ConvertTo-Json $record -Depth 5))
    Assert-KsTrialWindow $dir $timerArgs $deadline $timerXml -MinimumSeconds 360
    $timerVerified=$true
    Write-Host "ROLLBACK_AT=$($deadline.ToString('o'))"
    Write-Host 'TEMPORARY_ROLLBACK_ARMED=YES'

    Write-Host '=== CREATE AND APPLY NINE RULES ==='
    Assert-KsCleanBaseline
    $null=Assert-KsHostConfig $s -Expected ON
    if ((Get-FileHash -LiteralPath $settingsCopy).Hash -ne $settingsHash -or
        (Get-FileHash -LiteralPath $backup).Hash -ne $backupHash) { throw 'Backup/config integrity mismatch' }
    foreach ($spec in $plan) {
        Assert-KsTrialWindow $dir $timerArgs $deadline $timerXml -MinimumSeconds 240
        $policyTouched=$true
        Add-KsPlannedRule $spec
    }
    if (@(Get-NetFirewallRule -PolicyStore localhost).Count -ne 9) { throw 'Unexpected prepared rule count' }
    Invoke-KsGpUpdate
    $null=Assert-KsPreparedRules $s
    $null=Assert-KsHostConfig $s -Expected ON
    Assert-KsTrialWindow $dir $timerArgs $deadline $timerXml -MinimumSeconds 180
    Set-NetFirewallProfile -PolicyStore localhost -Profile Domain,Private,Public -DefaultOutboundAction Block -AllowLocalFirewallRules False -LogBlocked True
    Invoke-KsGpUpdate
    $null=Assert-KsPolicy $s
    Assert-KsTrialWindow $dir $timerArgs $deadline $timerXml -MinimumSeconds 120
    Assert-KsVpnConnectivity $s
    $null=Assert-KsPolicy $s
    Assert-KsTrialWindow $dir $timerArgs $deadline $timerXml -MinimumSeconds 90

    Write-Host 'SCOPED_POLICY_COMPARISON=PASS'
    Write-Host 'TRIAL_ACTIVE=YES'
    Write-Host 'AUTOMATIC_ROLLBACK_RETAINED=YES'
    Write-Host 'PERMANENT_COMMIT_IMPLEMENTED=NO'
    Write-Host 'FINAL_SECURITY_ACCEPTANCE=NOT_PERFORMED'
    Write-Host "RECOVERY_DIRECTORY=$dir"
    Write-Host "ROLLBACK_AT=$($deadline.ToString('o'))"
    Write-Warning 'The scheduled rollback restores outbound Allow. Keep Happ connected or close external applications; maintain console access.'
}
catch {
    $failure=$_
    if ($policyTouched -and $timerVerified) {
        try {
            $null=Assert-KsTaskDefinition $timerName $timerArgs $true
            if ((Export-ScheduledTask -TaskName $timerName -TaskPath '\') -cne $timerXml) {
                throw 'Rollback definition changed; do not start an unverified task'
            }
            if (-not (Test-Path -LiteralPath (Join-Path $dir 'rollback.log'))) {
                Start-ScheduledTask -TaskName $timerName -TaskPath '\'
                Write-Warning 'Immediate SYSTEM rollback requested, not yet verified. Timed task retained.'
            } else { Write-Warning 'Rollback log exists; inspect current task state and fresh report.' }
        }
        catch { Write-Error -ErrorRecord $_ -ErrorAction Continue }
    }
    throw $failure
}
finally {
    try {
        if ($null -ne $lock) {
            if ($held) { $lock.ReleaseMutex() }
            $lock.Dispose()
        }
    }
    finally {
        Write-Host ''
        Write-Host '======== END: VPNKS-INSTALL-01-DISCOVER-PLAN ========' -ForegroundColor Green
    }
}
