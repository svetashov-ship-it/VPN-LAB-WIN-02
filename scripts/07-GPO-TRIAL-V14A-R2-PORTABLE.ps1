& {
    Write-Host "******** START: VPNLAB-WIN02-07-GPO-TRIAL-V14A-R2-PORTABLE ********" -ForegroundColor Red
    $ErrorActionPreference = 'Stop'
    $armed = $false
    try {
        Write-Host ""
        # Reconstructed from the last chat candidate, NOT tested on Windows.
        # Elevated Windows PowerShell 5.1 on VPN-LAB-WIN-02 only.
        $s = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'settings.local.json') -Raw | ConvertFrom-Json
        if ($s.AuthorizeTemporaryTrial -ne $true) { throw "Local explicit authorization required" }
        if ($env:COMPUTERNAME -ne $s.HostName) { throw "Unexpected host" }
        $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw "Administrator required" }
        $nic = [string]$s.EthernetAlias
        $tun = [string]$s.TunAlias
        $lan = [string]$s.LanCidr
        $vpn = [string]$s.VpnEndpoint
        $xray = [string]$s.XrayPath
        $dhcp = [string]$s.DhcpServer
        $taskName = 'VPNLAB-WIN02-GPO-TrialRollback'
        $prefix = 'VPNLAB-KS-GPO-'
        Write-Host "=== PREFLIGHT ==="
        Get-Date -Format o
        foreach ($v in @($vpn,$s.ExpectedEgress,$s.RdpClient,$dhcp)) {
            $ip = [ipaddress]::Parse($v)
            if ($ip.AddressFamily -ne 'InterNetwork' -or
                $v -match '^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)') { throw "Replace example IPv4 values locally" }
        }
        if ($lan -notmatch '^\d{1,3}(\.\d{1,3}){3}/24$' -or $lan -like '192.0.2.*') { throw "Supply verified LAN /24" }
        if ($nic -eq $tun) { throw "Interfaces must differ" }
        foreach ($svc in @('BFE','MpsSvc','Schedule')) {
            if ((Get-Service $svc).Status -ne 'Running') { throw "Service not running: $svc" }
        }
        foreach ($alias in @($nic,$tun)) {
            if ((Get-NetAdapter -Name $alias).Status -ne 'Up') { throw "Interface not active: $alias" }
        }
        if ((Get-FileHash -LiteralPath $xray -Algorithm SHA256).Hash -ne $s.XraySha256) { throw "Xray hash mismatch" }
        $ids = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq $xray } | Select-Object -ExpandProperty ProcessId)
        if (@(Get-NetTCPConnection -State Established | Where-Object { $_.OwningProcess -in $ids -and $_.RemoteAddress -eq $vpn -and $_.RemotePort -eq 443 }).Count -eq 0) { throw "Expected Xray endpoint connection missing" }
        function Assert-Rdp {
            if (@(Get-NetTCPConnection -LocalPort 3389 | Where-Object { $_.State -eq 'Established' -and $_.RemoteAddress -eq $s.RdpClient }).Count -eq 0) { throw "Expected RDP connection missing" }
        }
        Assert-Rdp
        function Assert-CleanPolicy {
            if (@(Get-NetFirewallRule -PolicyStore localhost).Count -ne 0) { throw "GPO already has firewall rules" }
            $gp = @(Get-NetFirewallProfile -PolicyStore localhost)
            if ($gp.Count -ne 3) { throw "Unexpected GPO profile count" }
            foreach ($p in $gp) {
                if ($p.DefaultOutboundAction -ne 'NotConfigured' -or $p.AllowLocalFirewallRules -ne 'NotConfigured' -or $p.LogBlocked -ne 'NotConfigured') { throw "GPO not clean" }
            }
            $ap = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
            if ($ap.Count -ne 3) { throw "Unexpected effective profile count" }
            foreach ($p in $ap) {
                if ($p.Enabled -ne 'True' -or $p.DefaultInboundAction -ne 'Block' -or $p.DefaultOutboundAction -ne 'Allow' -or $p.AllowLocalFirewallRules -ne 'True') { throw "Unexpected effective profile" }
            }
        }
        Assert-CleanPolicy
        Get-Service -Name BFE,MpsSvc,Schedule,gpsvc | Format-Table Name,Status,StartType
        Write-Host 'GPSVC_CONTINUOUS_RUNNING_REQUIRED=NO'
        gpupdate.exe /target:computer /force /wait:60
        if ($LASTEXITCODE -ne 0) { throw "Group Policy functional check failed: $LASTEXITCODE" }
        Assert-CleanPolicy
        Write-Host 'GPSVC_FUNCTIONAL_CHECK=PASS'
        if (@(Get-ScheduledTask | Where-Object { $_.TaskName -eq $taskName }).Count) { throw "Previous rollback task present; verify before removal" }

        Write-Host "=== BACKUP ==="
        $dir = Join-Path $env:ProgramData ("VPN-LAB-WIN-02\gpo-trials\" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        $backup = Join-Path $dir 'firewall-pre-trial.wfw'
        $log = Join-Path $dir 'rollback-result.txt'
        netsh.exe advfirewall export "$backup"
        if ($LASTEXITCODE -ne 0) { throw "WFW export failed: $LASTEXITCODE" }
        if ((Get-Item -LiteralPath $backup).Length -le 0) { throw "Empty backup" }
        Get-FileHash -LiteralPath $backup -Algorithm SHA256 | Format-List
        Copy-Item -LiteralPath "$env:SystemRoot\System32\GroupPolicy" -Destination (Join-Path $dir 'GroupPolicy-before') -Recurse -Force
        Write-Host "BACKUP_DIRECTORY=$dir"

        Write-Host "=== ARM SYSTEM ROLLBACK ==="
        # Embed code in task action, not an external mutable script path.
        $rollback = @'
$ErrorActionPreference = 'Stop'
$log = '__LOG__'
try {
    "ROLLBACK_STARTED=$(Get-Date -Format o)" | Set-Content -LiteralPath $log
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    "IDENTITY=$($id.Name)" | Add-Content -LiteralPath $log
    if ($id.User.Value -ne 'S-1-5-18') { throw "Not SYSTEM" }
    Set-NetFirewallProfile -PolicyStore localhost -Profile Domain,Private,Public -DefaultOutboundAction NotConfigured -AllowLocalFirewallRules NotConfigured -LogBlocked NotConfigured
    gpupdate.exe /target:computer /force /wait:60 | Out-File -LiteralPath $log -Append
    if ($LASTEXITCODE -ne 0) { throw "Initial gpupdate failed: $LASTEXITCODE" }
    foreach ($r in @(Get-NetFirewallRule -PolicyStore localhost | Where-Object { $_.Name -like 'VPNLAB-KS-GPO-*' })) {
        Remove-NetFirewallRule -PolicyStore localhost -Name $r.Name
    }
    gpupdate.exe /target:computer /force /wait:60 | Out-File -LiteralPath $log -Append
    if ($LASTEXITCODE -ne 0) { throw "Final gpupdate failed: $LASTEXITCODE" }
    $g = @(Get-NetFirewallProfile -PolicyStore localhost)
    $a = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($g.Count -ne 3 -or $a.Count -ne 3) { throw "Unexpected profile count" }
    foreach ($p in $g) {
        if ($p.DefaultOutboundAction -ne 'NotConfigured' -or $p.AllowLocalFirewallRules -ne 'NotConfigured' -or $p.LogBlocked -ne 'NotConfigured') { throw "GPO restore incomplete" }
    }
    foreach ($p in $a) {
        if ($p.Enabled -ne 'True' -or $p.DefaultInboundAction -ne 'Block' -or $p.DefaultOutboundAction -ne 'Allow' -or $p.AllowLocalFirewallRules -ne 'True') { throw "Effective restore incomplete" }
    }
    foreach ($store in @('localhost','ActiveStore')) {
        if (@(Get-NetFirewallRule -PolicyStore $store | Where-Object { $_.Name -like 'VPNLAB-KS-GPO-*' }).Count -ne 0) { throw "Remaining rules: $store" }
    }
    @('GPO_PROFILES_RESTORED=YES','EFFECTIVE_POLICY_RESTORED=YES','KILL_SWITCH_RULES_REMAINING=0','ROLLBACK_RESULT=PASS') | Add-Content -LiteralPath $log
    exit 0
}
catch {
    'ROLLBACK_RESULT=FAIL' | Add-Content -LiteralPath $log
    $_ | Out-String | Add-Content -LiteralPath $log
    throw
}
'@
        $rollback = $rollback.Replace('__LOG__',$log.Replace("'","''"))
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($rollback))
        $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $action = New-ScheduledTaskAction -Execute $exe -Argument "-NoProfile -NonInteractive -EncodedCommand $encoded"
        $at = (Get-Date).AddMinutes(10)
        $trigger = New-ScheduledTaskTrigger -Once -At $at
        $who = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $who -Settings $settings | Out-Null
        $armed = $true
        $info = Get-ScheduledTaskInfo -TaskName $taskName
        if ($info.NextRunTime -le (Get-Date)) { throw "Rollback timer invalid" }
        Write-Host "ROLLBACK_ARMED=YES"
        Write-Host "ROLLBACK_AT=$at"
        Write-Host "ROLLBACK_LOG=$log"

        Write-Host "=== CREATE NINE LOCAL GPO RULES ==="
        $common = @{PolicyStore='localhost';Profile='Any';Enabled='True';Group='VPN-LAB-WIN-02'}
        New-NetFirewallRule @common -Name ($prefix+'TUN') -DisplayName 'VPNLAB Allow Happ TUN' -Direction Outbound -Action Allow -InterfaceAlias $tun | Out-Null
        New-NetFirewallRule @common -Name ($prefix+'XRAY') -DisplayName 'VPNLAB Allow Xray endpoint' -Direction Outbound -Action Allow -Program $xray -InterfaceAlias $nic -RemoteAddress $vpn -Protocol TCP -RemotePort 443 | Out-Null
        New-NetFirewallRule @common -Name ($prefix+'LAN') -DisplayName 'VPNLAB Allow LAN' -Direction Outbound -Action Allow -InterfaceAlias $nic -RemoteAddress $lan | Out-Null
        foreach ($protocol in @('TCP','UDP')) {
            New-NetFirewallRule @common -Name ($prefix+"RDP-$protocol") -DisplayName "VPNLAB Allow LAN RDP $protocol" -Direction Inbound -Action Allow -InterfaceAlias $nic -RemoteAddress $lan -Protocol $protocol -LocalPort 3389 -Service TermService | Out-Null
        }
        New-NetFirewallRule @common -Name ($prefix+'DHCP-OUT') -DisplayName 'VPNLAB DHCP requests' -Direction Outbound -Action Allow -InterfaceAlias $nic -Program "$env:SystemRoot\System32\svchost.exe" -Service Dhcp -Protocol UDP -LocalPort 68 -RemotePort 67 -RemoteAddress @($dhcp,'255.255.255.255') | Out-Null
        New-NetFirewallRule @common -Name ($prefix+'DHCP-IN') -DisplayName 'VPNLAB DHCP responses' -Direction Inbound -Action Allow -InterfaceAlias $nic -Program "$env:SystemRoot\System32\svchost.exe" -Service Dhcp -Protocol UDP -LocalPort 68 -RemotePort 67 -RemoteAddress $dhcp | Out-Null
        foreach ($protocol in @('TCP','UDP')) {
            New-NetFirewallRule @common -Name ($prefix+"DNS-BLOCK-$protocol") -DisplayName "VPNLAB Block physical DNS $protocol" -Direction Outbound -Action Block -InterfaceAlias $nic -Protocol $protocol -RemotePort 53 | Out-Null
        }
        if (@(Get-NetFirewallRule -PolicyStore localhost | Where-Object { $_.Name -like "$prefix*" }).Count -ne 9) { throw "Expected nine stored rules" }
        gpupdate.exe /target:computer /force /wait:60
        if ($LASTEXITCODE -ne 0) { throw "Initial gpupdate failed: $LASTEXITCODE" }
        $prepared = @(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore | Where-Object { $_.Name -like "$prefix*" })
        if ($prepared.Count -ne 9 -or @($prepared | Where-Object { $_.PolicyStoreSourceType -ne 'GroupPolicy' }).Count -ne 0) { throw "Prepared rule verification failed" }

        Write-Host "=== ACTIVATE AND VERIFY ==="
        if ((Get-Date) -ge $at.AddMinutes(-4)) { throw "Insufficient time before rollback" }
        Set-NetFirewallProfile -PolicyStore localhost -Profile Domain,Private,Public -DefaultOutboundAction Block -AllowLocalFirewallRules False -LogBlocked True
        gpupdate.exe /target:computer /force /wait:60
        if ($LASTEXITCODE -ne 0) { throw "Strict gpupdate failed: $LASTEXITCODE" }
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        if ($profiles.Count -ne 3) { throw "Unexpected profile count" }
        $profiles | Format-Table Name,Enabled,DefaultInboundAction,DefaultOutboundAction,AllowLocalFirewallRules,LogBlocked
        foreach ($p in $profiles) {
            if ($p.Enabled -ne 'True' -or $p.DefaultInboundAction -ne 'Block' -or $p.DefaultOutboundAction -ne 'Block' -or $p.AllowLocalFirewallRules -ne 'False' -or $p.LogBlocked -ne 'True') { throw "Strict policy verification failed" }
        }
        $active = @(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore)
        $ks = @($active | Where-Object { $_.Name -like "$prefix*" })
        if ($ks.Count -ne 9) { throw "Expected nine active rules" }
        $ks | Format-Table Name,Direction,Action,EnforcementStatus,PolicyStoreSource -Wrap
        $unexpected = @($active | Where-Object { $_.Direction -eq 'Outbound' -and $_.Action -eq 'Allow' -and $_.Enabled -eq 'True' -and $_.Name -notlike "$prefix*" -and $_.EnforcementStatus -contains 'Enforced' })
        Write-Host "UNEXPECTED_ENFORCED_ALLOWS=$($unexpected.Count)"
        if ($unexpected.Count) { throw "Unexpected enforced allows" }
        $public = curl.exe -4 --noproxy "*" --fail --connect-timeout 5 --max-time 15 --silent --show-error https://api.ipify.org
        $code = $LASTEXITCODE
        Write-Host "PUBLIC_IPV4=$public"
        Write-Host "CURL_EXIT_CODE=$code"
        if ($code -ne 0 -or ([string]$public).Trim() -ne $s.ExpectedEgress) { throw "Expected VPN egress not verified" }
        Assert-Rdp
        if ((Get-Date) -ge $at) { throw "Trial window has expired" }
        Write-Host "KILL_SWITCH_TRIAL_ACTIVE=YES"
        Write-Host "ROLLBACK_ARMED=YES"
        Write-Host "ROLLBACK_AT=$at"
        Write-Host "ROLLBACK_LOG=$log"
    }
    catch {
        if ($armed) {
            Write-Warning "Trial failed; requesting immediate rollback. Timed task is retained."
            try { Start-ScheduledTask -TaskName $taskName }
            catch { Write-Warning "Immediate rollback failed: $_" }
        }
        throw
    }
    finally {
        Write-Host ""
        Write-Host "======== END: VPNLAB-WIN02-07-GPO-TRIAL-V14A-R2-PORTABLE ========" -ForegroundColor Green
    }
}
