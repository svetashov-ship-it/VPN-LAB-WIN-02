& {
    Write-Host "******** START: VPNLAB-WIN02-07-ROLLBACK-VERIFY-PORTABLE ********" -ForegroundColor Red
    try {
        $ErrorActionPreference = 'Stop'
        Write-Host ""
        $s = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'settings.local.json') -Raw | ConvertFrom-Json
        if ($env:COMPUTERNAME -ne $s.HostName) { throw "Unexpected host" }
        Get-Date -Format o
        # Latest directory is a candidate; compare path with actual trial output.
        $root = Join-Path $env:ProgramData 'VPN-LAB-WIN-02\gpo-trials'
        $latest = Get-ChildItem -LiteralPath $root -Directory | Sort-Object CreationTime -Descending | Select-Object -First 1
        if (-not $latest) { throw "No trial directory" }
        $log = Join-Path $latest.FullName 'rollback-result.txt'
        Write-Host "ROLLBACK_LOG_CANDIDATE=$log"
        $report = Get-Content -LiteralPath $log
        $report | Write-Host
        if ($report -notcontains 'ROLLBACK_RESULT=PASS' -or $report -contains 'ROLLBACK_RESULT=FAIL') { throw "Rollback log does not confirm PASS" }
        $task = @(Get-ScheduledTask | Where-Object { $_.TaskName -eq 'VPNLAB-WIN02-GPO-TrialRollback' })
        if ($task.Count -gt 1) { throw "Ambiguous task" }
        if ($task.Count -eq 1) {
            $info = Get-ScheduledTaskInfo -TaskName $task[0].TaskName
            $info | Format-List LastRunTime,NextRunTime,LastTaskResult,NumberOfMissedRuns
            if ($task[0].State -ne 'Ready' -or $info.LastTaskResult -ne 0 -or $info.NextRunTime -gt (Get-Date)) { throw "Rollback task not safely completed" }
        } else { Write-Host "ROLLBACK_TASK_ABSENT=YES" }
        $gp = @(Get-NetFirewallProfile -PolicyStore localhost)
        $ap = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        $gp | Format-Table Name,DefaultOutboundAction,AllowLocalFirewallRules,LogBlocked
        $ap | Format-Table Name,Enabled,DefaultInboundAction,DefaultOutboundAction,AllowLocalFirewallRules
        if ($gp.Count -ne 3 -or $ap.Count -ne 3) { throw "Unexpected profile count" }
        foreach ($p in $gp) {
            if ($p.DefaultOutboundAction -ne 'NotConfigured' -or $p.AllowLocalFirewallRules -ne 'NotConfigured' -or $p.LogBlocked -ne 'NotConfigured') { throw "GPO not restored" }
        }
        foreach ($p in $ap) {
            if ($p.Enabled -ne 'True' -or $p.DefaultInboundAction -ne 'Block' -or $p.DefaultOutboundAction -ne 'Allow' -or $p.AllowLocalFirewallRules -ne 'True') { throw "Effective policy not restored" }
        }
        foreach ($store in @('localhost','ActiveStore')) {
            $count = @(Get-NetFirewallRule -PolicyStore $store | Where-Object { $_.Name -like 'VPNLAB-KS-GPO-*' }).Count
            Write-Host "STORE=$store KS_RULES_REMAINING=$count"
            if ($count) { throw "Remaining Kill Switch rules" }
        }
        Get-NetTCPConnection -LocalPort 3389 | Format-Table LocalAddress,RemoteAddress,State
        Write-Host "RESTORED_POLICY_VERIFIED=YES"
        Write-Host "CONFIGURATION_CHANGED=NO"
        # Does not unregister tasks; confirm current log path before any cleanup.
    }
    finally {
        Write-Host ""
        Write-Host "======== END: VPNLAB-WIN02-07-ROLLBACK-VERIFY-PORTABLE ========" -ForegroundColor Green
    }
}
