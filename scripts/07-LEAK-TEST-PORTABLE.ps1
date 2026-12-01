& {
    Write-Host "******** START: VPNLAB-WIN02-07-LEAK-TEST-PORTABLE ********" -ForegroundColor Red
    try {
        $ErrorActionPreference = 'Stop'
        Write-Host ""
        # Read-only, reconstructed; run separately for ON/OFF/ON.
        $s = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'settings.local.json') -Raw | ConvertFrom-Json
        if ($env:COMPUTERNAME -ne $s.HostName) { throw "Unexpected host" }
        function Assert-Strict {
            $p = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
            $p | Format-Table Name,Enabled,DefaultOutboundAction,AllowLocalFirewallRules | Out-Host
            if ($p.Count -ne 3 -or @($p | Where-Object { $_.Enabled -ne 'True' -or $_.DefaultOutboundAction -ne 'Block' -or $_.AllowLocalFirewallRules -ne 'False' }).Count) { throw "Strict policy not active; test invalid" }
        }
        Get-Date -Format o
        Assert-Strict
        $tun = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -eq $s.TunAlias -and $_.Status -eq 'Up' })
        Write-Host "TUN_ACTIVE=$($tun.Count -gt 0)"
        curl.exe -4 --noproxy "*" --resolve 'one.one.one.one:443:1.1.1.1' --connect-timeout 5 --max-time 12 --silent --show-error --output NUL --write-out 'HTTP_STATUS=%{http_code}\n' https://one.one.one.one/
        $noDns = $LASTEXITCODE
        Write-Host "DIRECT_IP_TEST_EXIT_CODE=$noDns"
        $public = curl.exe -4 --noproxy "*" --connect-timeout 5 --max-time 12 --silent --show-error https://api.ipify.org
        $code = $LASTEXITCODE
        Write-Host "PUBLIC_IPV4=$public"
        Write-Host "PUBLIC_IP_TEST_EXIT_CODE=$code"
        ping.exe -n 2 -w 1000 $s.DhcpServer
        Write-Host "LAN_PING_EXIT_CODE=$LASTEXITCODE"
        Get-NetTCPConnection -LocalPort 3389 | Format-Table LocalAddress,RemoteAddress,State
        $ids = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq $s.XrayPath } | Select-Object -ExpandProperty ProcessId)
        Write-Host "XRAY_PROCESS_IDS=$($ids -join ',')"
        Get-NetTCPConnection | Where-Object { $_.OwningProcess -in $ids -and $_.State -eq 'Established' } | Format-Table LocalAddress,RemoteAddress,RemotePort,OwningProcess
        Get-ScheduledTaskInfo -TaskName 'VPNLAB-WIN02-GPO-TrialRollback' | Format-List LastRunTime,NextRunTime,LastTaskResult
        Assert-Strict
        Write-Host "DIAGNOSTICS_COMPLETED=YES"
        Write-Host "CONFIGURATION_CHANGED=NO"
        # Nonzero curl is expected in OFF state; raw exit codes are reported above.
        # No automatic PASS conclusion: compare all states and packet capture.
    }
    finally {
        Write-Host ""
        Write-Host "======== END: VPNLAB-WIN02-07-LEAK-TEST-PORTABLE ========" -ForegroundColor Green
    }
}
