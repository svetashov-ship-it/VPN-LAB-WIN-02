# Windows PowerShell 5.1 x64, elevated, on the second test PC.
# Status is read-only. Restore is explicitly fail-open; Cleanup only after verified rollback.
[CmdletBinding()]
param(
    [ValidateSet('Status','Restore','Cleanup')][string]$Mode='Status',
    [Parameter(Mandatory)][string]$TrialDirectory,
    [switch]$ConfirmFailOpenRollback
)
Write-Host '******** START: VPNKS-INSTALL-06-RESTORE ********' -ForegroundColor Red
$lock=$null
$held=$false
try {
    $ErrorActionPreference='Stop'
    Write-Host ''
    Import-Module (Join-Path $PSScriptRoot 'KillSwitch.ReadOnly.psm1') -Force -ErrorAction Stop
    Import-Module (Join-Path $PSScriptRoot 'KillSwitch.Trial.psm1') -Force -ErrorAction Stop
    Assert-KsWindows
    if ($Mode -ne 'Status') {
        if (-not $ConfirmFailOpenRollback) { throw 'Explicit confirmation of outbound Allow recovery required' }
        $lock=New-Object Threading.Mutex($false,'Global\VPNKS-Portable-Installer')
        try { $held=$lock.WaitOne(0) }
        catch [Threading.AbandonedMutexException] {
            $held=$true
            Write-Warning 'Previous installer ended unexpectedly; proceeding with recovery validation only.'
        }
        if (-not $held) { throw 'Installer operation is still active; do not race policy writes' }
    }

    $dir=Assert-KsRecoveryDirectory $TrialDirectory
    $recordPath=Join-Path $dir 'trial-record.json'
    $settingsPath=Join-Path $dir 'settings.local.json'
    $xmlPath=Join-Path $dir 'trial-task.xml'
    $backupPath=Join-Path $dir 'firewall-before.wfw'
    foreach ($path in @($recordPath,$settingsPath,$xmlPath,$backupPath)) {
        $item=Get-Item -LiteralPath $path -Force
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Unexpected recovery bundle object: $path"
        }
    }
    $rec=Get-Content -LiteralPath $recordPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($rec.SchemaVersion -ne 1 -or $rec.Policy -ne 'V1.4A-R2' -or
        $rec.HostName -ne $env:COMPUTERNAME -or $rec.TaskName -ne 'VPNKS-Portable-TrialRollback' -or
        (Get-FileHash -LiteralPath $settingsPath).Hash -ne $rec.SettingsSHA256 -or
        (Get-FileHash -LiteralPath $xmlPath).Hash -ne $rec.TaskXmlSHA256 -or
        (Get-FileHash -LiteralPath $backupPath).Hash -ne $rec.BackupSHA256) {
        throw 'Recovery bundle identity or integrity mismatch'
    }
    $s=Read-KsSettings $settingsPath
    if ($s.HostName -ne $env:COMPUTERNAME) { throw 'Wrong host' }
    $plan=@(Get-KsRulePlan $s)
    $code=Get-KsRollbackCode $dir $s.HostName @($plan.Name)
    $argsText='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $xml=Get-Content -LiteralPath $xmlPath -Raw -Encoding UTF8
    $name='VPNKS-Portable-TrialRollback'
    $task=Get-KsRecoveryTask $name
    $info=Get-ScheduledTaskInfo -TaskName $name -TaskPath '\'
    $task | Select-Object TaskName,TaskPath,State | Format-List
    $info | Select-Object LastRunTime,LastTaskResult,NextRunTime | Format-List
    if ((Export-ScheduledTask -TaskName $name -TaskPath '\') -cne $xml) {
        throw 'Recovery task XML mismatch; do not execute or remove it'
    }
    if ($task.State -eq 'Running' -or $task.State -eq 'Queued') {
        if ($Mode -ne 'Status') { throw 'Recovery already running; do not start or delete it' }
        Write-Host 'ROLLBACK_RESULT=PENDING'
        return
    }
    $null=Assert-KsTaskDefinition $name $argsText $true
    Write-Host 'RECOVERY_DEFINITION=PASS'
    $log=Join-Path $dir 'rollback.log'

    if ($Mode -eq 'Status') {
        if (-not (Test-Path -LiteralPath $log)) {
            if ($info.NextRunTime -le (Get-Date)) { throw 'Rollback deadline passed without a report' }
            Write-Host 'ROLLBACK_RESULT=PENDING'
            return
        }
        Assert-KsRecoveryResult $dir $name
        Write-Host 'OUTBOUND_BASELINE_RESTORED=YES'
        Write-Host 'TASK_RETAINED=YES'
        return
    }
    if ($Mode -eq 'Restore') {
        Write-Warning 'Recovery restores outbound Allow. Keep Happ connected or close external apps and isolate WAN as appropriate.'
        $requested=[datetime]::UtcNow
        Start-ScheduledTask -TaskName $name -TaskPath '\'
        Wait-KsRecovery $dir $name $requested -PreviousRunTime $info.LastRunTime
        Write-Host 'RESTORE_RESULT=PASS'
        Write-Host 'TASK_RETAINED=YES'
        return
    }
    # Cleanup cannot remove a still-needed timer. Require actual successful recovery and live clean baseline.
    Assert-KsRecoveryResult $dir $name
    $null=Assert-KsTaskDefinition $name $argsText $true
    if ((Export-ScheduledTask -TaskName $name -TaskPath '\') -cne $xml) { throw 'Recovery task changed' }
    Assert-KsCleanBaseline
    Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false
    if (@(Get-ScheduledTask | Where-Object { $_.TaskName -eq $name -and $_.TaskPath -eq '\' }).Count -ne 0) {
        throw 'Cleanup not verified'
    }
    Assert-KsCleanBaseline
    Write-Host 'CLEANUP_RESULT=PASS'
    Write-Host 'RECOVERY_EVIDENCE_RETAINED=YES'
    Write-Host 'PERMANENT_KILL_SWITCH_ACTIVE=NO'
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
        Write-Host '======== END: VPNKS-INSTALL-06-RESTORE ========' -ForegroundColor Green
    }
}
