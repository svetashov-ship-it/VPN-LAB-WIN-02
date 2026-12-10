# Windows PowerShell 5.1. Mutating library; only import through reviewed entry points.
Import-Module (Join-Path $PSScriptRoot 'KillSwitch.ReadOnly.psm1') -ErrorAction Stop

function Assert-KsRecoveryDirectory {
    param([Parameter(Mandatory)][string]$Path)
    $full=[IO.Path]::GetFullPath($Path)
    $parent=[IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')
    if ([IO.Path]::GetDirectoryName($full) -ne $parent -or
        [IO.Path]::GetFileName($full) -notmatch '^VPNKS-Portable-[a-f0-9]{32}$') {
        throw 'Recovery path must be a dedicated installer directory under ProgramData'
    }
    foreach ($p in @($parent,$full)) {
        $item=Get-Item -LiteralPath $p -Force -ErrorAction Stop
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected recovery path/reparse point'
        }
    }
    $acl=Get-Acl -LiteralPath $full -ErrorAction Stop
    $trusted=@('S-1-5-18','S-1-5-32-544')
    $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or
        $rules.Count -ne 2 -or @($rules | Where-Object {
            $_.IdentityReference.Value -notin $trusted -or $_.AccessControlType -ne 'Allow' -or
            $_.FileSystemRights -ne 'FullControl' -or $_.IsInherited -or
            $_.InheritanceFlags -ne ([Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit') -or
            $_.PropagationFlags -ne 'None'
        }).Count -ne 0 -or @($rules.IdentityReference.Value | Sort-Object -Unique).Count -ne 2) {
        throw 'Recovery directory ACL is not the expected protected SYSTEM/Administrators ACL'
    }
    return $full
}

function New-KsRecoveryDirectory {
    $parent=Get-Item -LiteralPath $env:ProgramData -Force
    if (-not $parent.PSIsContainer -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unsupported ProgramData location'
    }
    $path=Join-Path $parent.FullName ('VPNKS-Portable-'+[guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $path) { throw 'Unexpected existing recovery directory' }
    $acl=New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $rule=New-Object Security.AccessControl.FileSystemAccessRule(
            ([Security.Principal.SecurityIdentifier]$sid),
            ([Security.AccessControl.FileSystemRights]::FullControl),
            ([Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'),
            ([Security.AccessControl.PropagationFlags]::None),
            ([Security.AccessControl.AccessControlType]::Allow))
        $acl.AddAccessRule($rule)
    }
    $null=[IO.Directory]::CreateDirectory($path,$acl)
    Assert-KsRecoveryDirectory $path
}

function Get-KsRollbackCode {
    param([string]$Directory,[string]$HostName,[string[]]$Names,[switch]$ProbeOnly)
    $fixed=@('TUN','XRAY','LAN','RDP-TCP','RDP-UDP','DHCP-OUT','DHCP-IN','DNS-BLOCK-TCP','DNS-BLOCK-UDP' | ForEach-Object { 'VPNLAB-KS-GPO-'+$_ })
    if ($Names.Count -ne 9 -or @(Compare-Object -ReferenceObject $fixed -DifferenceObject $Names).Count -ne 0) {
        throw 'Rollback worker accepts only the nine project rule identities'
    }
    $d=[ordered]@{Directory=$Directory;HostName=$HostName;Names=$Names;ProbeOnly=[bool]$ProbeOnly}
    $encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $d -Compress)))
    $template=@'
Write-Host '******** START: VPNKS-INSTALL-05-SYSTEM-RECOVERY ********' -ForegroundColor Red
try {
    $ErrorActionPreference='Stop'
    Write-Host ''
    $d=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__DATA__')) | ConvertFrom-Json
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18' -or $env:COMPUTERNAME -ne $d.HostName) {
        throw 'SYSTEM and original host required'
    }
    $dir=[IO.Path]::GetFullPath([string]$d.Directory)
    $parent=[IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')
    if ([IO.Path]::GetDirectoryName($dir) -ne $parent -or [IO.Path]::GetFileName($dir) -notmatch '^VPNKS-Portable-[a-f0-9]{32}$') {
        throw 'Unexpected recovery path'
    }
    foreach ($p in @($parent,$dir)) {
        $i=Get-Item -LiteralPath $p -Force
        if (-not $i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe recovery directory' }
    }
    $acl=Get-Acl -LiteralPath $dir
    $trusted=@('S-1-5-18','S-1-5-32-544')
    $ar=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or
        $ar.Count -ne 2 -or @($ar | Where-Object {
            $_.IdentityReference.Value -notin $trusted -or $_.AccessControlType -ne 'Allow' -or
            $_.FileSystemRights -ne 'FullControl' -or $_.IsInherited -or
            $_.InheritanceFlags -ne ([Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit') -or $_.PropagationFlags -ne 'None'
        }).Count -ne 0 -or @($ar.IdentityReference.Value | Sort-Object -Unique).Count -ne 2) { throw 'Unexpected recovery ACL' }
    $names=@($d.Names)
    $fixed=@('TUN','XRAY','LAN','RDP-TCP','RDP-UDP','DHCP-OUT','DHCP-IN','DNS-BLOCK-TCP','DNS-BLOCK-UDP' | ForEach-Object { 'VPNLAB-KS-GPO-'+$_ })
    if ($names.Count -ne 9 -or @(Compare-Object -ReferenceObject $fixed -DifferenceObject $names).Count -ne 0) {
        throw 'Invalid embedded rule inventory'
    }
    $log=Join-Path $dir $(if ($d.ProbeOnly) {'probe.log'} else {'rollback.log'})
    if (Test-Path -LiteralPath $log) {
        $i=Get-Item -LiteralPath $log -Force
        if ($i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unsafe existing log' }
        Copy-Item -LiteralPath $log -Destination (Join-Path $dir ('previous-'+[guid]::NewGuid().ToString('N')+'.log'))
    }
    @("STARTED=$([datetime]::UtcNow.ToString('o'))",'IDENTITY=S-1-5-18',"PROBE_ONLY=$($d.ProbeOnly)") | Set-Content -LiteralPath $log -Encoding UTF8
    try {
        $g=@(Get-NetFirewallProfile -PolicyStore localhost)
        if ($g.Count -ne 3 -or @($g | Where-Object {
            $_.DefaultOutboundAction -notin @('NotConfigured','Block') -or
            $_.AllowLocalFirewallRules -notin @('NotConfigured','False') -or
            $_.LogBlocked -notin @('NotConfigured','True')
        }).Count -ne 0) { throw 'Unexpected local profile changes; manual recovery required' }
        $local=@(Get-NetFirewallRule -PolicyStore localhost)
        if (@($local | Where-Object { $_.Name -notin $names -or $_.Group -ne 'VPNKS-Portable-v1' }).Count -ne 0) {
            throw 'Foreign local GPO rules; refusing broad reset'
        }
        $active=@(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore)
        if (@($active | Where-Object {
            $_.Enabled -eq 'True' -and $_.PolicyStoreSourceType -eq 'GroupPolicy' -and
            ($_.Name -notin $names -or $_.Group -ne 'VPNKS-Portable-v1')
        }).Count -ne 0) { throw 'Foreign effective GPO rules; manual recovery required' }
        if ($d.ProbeOnly) {
            if ($local.Count -ne 0 -or @($g | Where-Object {
                $_.DefaultOutboundAction -ne 'NotConfigured' -or $_.AllowLocalFirewallRules -ne 'NotConfigured' -or $_.LogBlocked -ne 'NotConfigured'
            }).Count -ne 0) { throw 'Probe is read-only and requires clean baseline' }
        } else {
            Set-NetFirewallProfile -PolicyStore localhost -Profile Domain,Private,Public -DefaultOutboundAction NotConfigured -AllowLocalFirewallRules NotConfigured -LogBlocked NotConfigured
            & "$env:SystemRoot\System32\gpupdate.exe" /target:computer /force /wait:60 | Out-File -LiteralPath $log -Append -Encoding UTF8
            if ($LASTEXITCODE -ne 0) { throw "Initial gpupdate failed: $LASTEXITCODE" }
            foreach ($rule in $local) {
                Remove-NetFirewallRule -PolicyStore localhost -Name $rule.Name -ErrorAction Stop
            }
            & "$env:SystemRoot\System32\gpupdate.exe" /target:computer /force /wait:60 | Out-File -LiteralPath $log -Append -Encoding UTF8
            if ($LASTEXITCODE -ne 0) { throw "Final gpupdate failed: $LASTEXITCODE" }
        }
        $g=@(Get-NetFirewallProfile -PolicyStore localhost)
        $a=@(Get-NetFirewallProfile -PolicyStore ActiveStore)
        if ($g.Count -ne 3 -or $a.Count -ne 3 -or @(Get-NetFirewallRule -PolicyStore localhost).Count -ne 0 -or
            @($g | Where-Object {
                $_.DefaultOutboundAction -ne 'NotConfigured' -or $_.AllowLocalFirewallRules -ne 'NotConfigured' -or $_.LogBlocked -ne 'NotConfigured'
            }).Count -ne 0 -or @($a | Where-Object {
                $_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block' -or $_.DefaultOutboundAction -ne 'Allow' -or $_.AllowLocalFirewallRules -ne 'True'
            }).Count -ne 0 -or @(Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object { $_.Name -in $names }).Count -ne 0) {
            throw 'Effective baseline restoration not verified'
        }
        @('GPO_PROFILES_RESTORED=YES','EFFECTIVE_POLICY_RESTORED=YES','KILL_SWITCH_RULES_REMAINING=0','ROLLBACK_RESULT=PASS',"FINISHED=$([datetime]::UtcNow.ToString('o'))") |
            Add-Content -LiteralPath $log -Encoding UTF8
    }
    catch {
        'ROLLBACK_RESULT=FAIL' | Add-Content -LiteralPath $log -Encoding UTF8
        $_ | Out-String | Add-Content -LiteralPath $log -Encoding UTF8
        throw
    }
}
finally {
    Write-Host ''
    Write-Host '======== END: VPNKS-INSTALL-05-SYSTEM-RECOVERY ========' -ForegroundColor Green
}
'@
    $code=$template.Replace('__DATA__',$encoded)
    $tokens=$null; $errors=$null
    $null=[System.Management.Automation.Language.Parser]::ParseInput($code,[ref]$tokens,[ref]$errors)
    if (@($errors).Count -ne 0) { throw "Embedded worker parser error: $($errors -join '; ')" }
    return $code
}

function Get-KsRecoveryTask {
    param([string]$Name)
    $t=@(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -eq '\' -and $_.TaskName -eq $Name })
    if ($t.Count -ne 1) { throw "Expected one recovery task: $Name" }
    return $t[0]
}

function Assert-KsTaskDefinition {
    param([string]$Name,[string]$Arguments,[bool]$Timed)
    $t=Get-KsRecoveryTask $Name
    $ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if ($t.State -ne 'Ready' -or $t.Principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18') -or
        $t.Principal.LogonType -ne 'ServiceAccount' -or $t.Principal.RunLevel -ne 'Highest' -or
        @($t.Actions).Count -ne 1 -or $t.Actions[0].Execute -ne $ps -or $t.Actions[0].Arguments -cne $Arguments -or
        -not $t.Settings.StartWhenAvailable -or -not $t.Settings.Enabled -or -not $t.Settings.AllowDemandStart -or
        $t.Settings.DisallowStartIfOnBatteries -or $t.Settings.StopIfGoingOnBatteries -or
        $t.Settings.MultipleInstances -ne 'IgnoreNew') { throw "Unexpected recovery definition: $Name" }
    $tr=@($t.Triggers | Where-Object { $null -ne $_ })
    if (($Timed -and ($tr.Count -ne 1 -or -not $tr[0].Enabled -or $tr[0].CimClass.CimClassName -ne 'MSFT_TaskTimeTrigger')) -or
        (-not $Timed -and $tr.Count -ne 0)) { throw 'Unexpected recovery triggers' }
    return $t
}

function Register-KsRecoveryTask {
    param([string]$Name,[string]$Code,[datetime]$At,[switch]$Timed)
    if (@(Get-ScheduledTask | Where-Object { $_.TaskPath -eq '\' -and $_.TaskName -eq $Name }).Count) {
        throw "Task already exists: $Name"
    }
    $argsText='-NoProfile -NonInteractive -EncodedCommand '+[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Code))
    $action=New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -Argument $argsText
    $principal=New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
    $opts=New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
    $params=@{TaskName=$Name;TaskPath='\';Action=$action;Principal=$principal;Settings=$opts}
    if ($Timed) { $params.Trigger=New-ScheduledTaskTrigger -Once -At $At }
    Register-ScheduledTask @params | Out-Null
    $null=Assert-KsTaskDefinition $Name $argsText ([bool]$Timed)
    if ($Timed) {
        $i=Get-ScheduledTaskInfo -TaskName $Name -TaskPath '\'
        if ([math]::Abs(($i.NextRunTime-$At).TotalSeconds) -gt 5) { throw 'Unexpected scheduled rollback time' }
    }
    return $argsText
}

function Assert-KsRecoveryResult {
    param([string]$Directory,[string]$Name,[switch]$ProbeOnly)
    $dir=Assert-KsRecoveryDirectory $Directory
    $task=Get-KsRecoveryTask $Name
    $i=Get-ScheduledTaskInfo -TaskName $Name -TaskPath '\'
    if ($task.State -ne 'Ready' -or $i.LastTaskResult -ne 0) { throw 'Recovery task has not completed successfully' }
    $log=Join-Path $dir $(if ($ProbeOnly) {'probe.log'} else {'rollback.log'})
    $f=Get-Item -LiteralPath $log -Force
    if ($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected recovery log type' }
    $lines=Get-Content -LiteralPath $log
    foreach ($marker in @('IDENTITY=S-1-5-18',"PROBE_ONLY=$([bool]$ProbeOnly)",'GPO_PROFILES_RESTORED=YES','EFFECTIVE_POLICY_RESTORED=YES','KILL_SWITCH_RULES_REMAINING=0','ROLLBACK_RESULT=PASS')) {
        if ($lines -notcontains $marker) { throw "Recovery marker missing: $marker" }
    }
    if ($lines -contains 'ROLLBACK_RESULT=FAIL') { throw 'Recovery log contains failure' }
    $start=@($lines | Where-Object { $_ -like 'STARTED=*' })
    $end=@($lines | Where-Object { $_ -like 'FINISHED=*' })
    if ($start.Count -ne 1 -or $end.Count -ne 1) { throw 'Recovery timestamps missing' }
    $from=[datetimeoffset]::Parse($start[0].Substring(8)).UtcDateTime
    $to=[datetimeoffset]::Parse($end[0].Substring(9)).UtcDateTime
    if ($from -lt $i.LastRunTime.ToUniversalTime().AddSeconds(-5) -or $to -lt $from -or $to -gt [datetime]::UtcNow.AddSeconds(5)) {
        throw 'Recovery report is stale or inconsistent'
    }
    Assert-KsCleanBaseline
    Write-Host "SYSTEM_RECOVERY_RESULT=PASS PROBE_ONLY=$([bool]$ProbeOnly)"
}

function Wait-KsRecovery {
    param([string]$Directory,[string]$Name,[datetime]$RequestedUtc,[switch]$ProbeOnly,[datetime]$PreviousRunTime=[datetime]::MinValue)
    $until=[datetime]::UtcNow.AddSeconds(180)
    do {
        $t=Get-KsRecoveryTask $Name
        $i=Get-ScheduledTaskInfo -TaskName $Name -TaskPath '\'
        if ($i.LastRunTime -gt $PreviousRunTime -and $i.LastRunTime.ToUniversalTime() -ge $RequestedUtc.AddSeconds(-2) -and $t.State -eq 'Ready') {
            Assert-KsRecoveryResult $Directory $Name -ProbeOnly:$ProbeOnly
            return
        }
        Start-Sleep -Seconds 1
    } while ([datetime]::UtcNow -lt $until)
    throw 'Recovery completion not confirmed; inspect Task Scheduler and local log'
}

function Assert-KsTrialWindow {
    param([string]$Directory,[string]$Arguments,[datetime]$Deadline,[string]$Xml,[int]$MinimumSeconds=180)
    $name='VPNKS-Portable-TrialRollback'
    $null=Assert-KsTaskDefinition $name $Arguments $true
    $i=Get-ScheduledTaskInfo -TaskName $name -TaskPath '\'
    if ([math]::Abs(($i.NextRunTime-$Deadline).TotalSeconds) -gt 5 -or
        ($Deadline-(Get-Date)).TotalSeconds -lt $MinimumSeconds -or
        (Export-ScheduledTask -TaskName $name -TaskPath '\') -cne $Xml -or
        (Test-Path -LiteralPath (Join-Path $Directory 'rollback.log'))) {
        throw 'Verified rollback window unavailable'
    }
    Write-Host "ROLLBACK_SECONDS_REMAINING=$([math]::Floor(($Deadline-(Get-Date)).TotalSeconds))"
}

function Invoke-KsGpUpdate {
    & "$env:SystemRoot\System32\gpupdate.exe" /target:computer /force /wait:60 | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "gpupdate failed: $LASTEXITCODE" }
}

function Assert-KsVpnConnectivity {
    param($Settings)
    $curl=Join-Path $env:SystemRoot 'System32\curl.exe'
    if (-not (Test-Path -LiteralPath $curl -PathType Leaf)) { throw 'Windows curl unavailable' }
    $http=& $curl --disable -4 --noproxy '*' --resolve 'one.one.one.one:443:1.1.1.1' --connect-timeout 3 --max-time 8 --silent --show-error --output NUL --write-out '%{http_code}' https://one.one.one.one/
    if ($LASTEXITCODE -ne 0 -or ([string]$http).Trim() -ne '200') { throw 'Pinned VPN HTTPS positive control failed' }
    foreach ($url in @('https://api.ipify.org','https://ipv4.icanhazip.com')) {
        $ip=& $curl --disable -4 --noproxy '*' --fail --connect-timeout 3 --max-time 8 --silent --show-error $url
        if ($LASTEXITCODE -ne 0 -or (ConvertTo-KsIPv4 ([string]$ip).Trim()) -ne $Settings.ExpectedEgress) {
            throw "Expected VPN egress not verified: $url"
        }
    }
    $null=Assert-KsHostConfig $Settings -Expected ON
    Write-Host 'VPN_POSITIVE_CONTROL=PASS'
}

function Add-KsPlannedRule {
    param($Spec)
    $p=@{
        PolicyStore='localhost';Name=$Spec.Name;DisplayName=$Spec.Name;Group='VPNKS-Portable-v1'
        Profile='Any';Enabled='True';Direction=$Spec.Direction;Action=$Spec.Action
        InterfaceAlias=$Spec.InterfaceAlias
    }
    foreach ($f in @('Protocol','LocalPort','RemotePort','RemoteAddress','Program','Service')) {
        if (@($Spec.$f).Count -ne 1 -or [string](@($Spec.$f)[0]) -ne 'Any') { $p[$f]=$Spec.$f }
    }
    New-NetFirewallRule @p | Out-Null
}

Export-ModuleMember -Function Assert-KsRecoveryDirectory,New-KsRecoveryDirectory,Get-KsRollbackCode,Get-KsRecoveryTask,Assert-KsTaskDefinition,Register-KsRecoveryTask,Assert-KsRecoveryResult,Wait-KsRecovery,Assert-KsTrialWindow,Invoke-KsGpUpdate,Assert-KsVpnConnectivity,Add-KsPlannedRule
