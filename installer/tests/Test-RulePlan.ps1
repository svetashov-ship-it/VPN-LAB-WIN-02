# Windows PowerShell 5.1 x64, developer/test PC; no elevation or network required.
[CmdletBinding()]
param()
Write-Host '******** START: VPNKS-INSTALL-03-RULEPLAN-SELFTEST ********' -ForegroundColor Red
try {
    $ErrorActionPreference='Stop'
    Write-Host ''
    $dir=Split-Path -Parent $PSScriptRoot
    foreach ($path in @('Install-KillSwitch.ps1','Test-KillSwitch.ps1','KillSwitch.ReadOnly.psm1','KillSwitch.Trial.psm1','Restore-KillSwitch.ps1','tests\Test-RulePlan.ps1','tests\Test-RecoveryPlan.ps1','tests\Test-EntryPoints.ps1')) {
        $tokens=$null; $errors=$null
        $null=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $dir $path),[ref]$tokens,[ref]$errors)
        if (@($errors).Count -ne 0) { throw "Parser error: $path : $($errors -join '; ')" }
        Write-Host "AST_PARSE=PASS $path"
    }
    Import-Module (Join-Path $dir 'KillSwitch.ReadOnly.psm1') -Force
    function Assert-True([bool]$Condition,[string]$Label) {
        if (-not $Condition) { throw "Assertion failed: $Label" }
        Write-Host "PASS $Label"
    }
    function Assert-Rejected([scriptblock]$Action,[string]$Label) {
        $rejected=$false
        try { & $Action | Out-Null }
        catch { $rejected=$true }
        Assert-True $rejected $Label
    }
    # Synthetic documentation-only fixture. Does not read or modify live policy.
    $s=[pscustomobject]@{
        EthernetAlias='Ethernet-test'; TunAlias='happ-xray'; LanCidr='192.0.2.0/24'
        DhcpServer='192.0.2.1'; VpnEndpoint='198.51.100.10'
        XrayPath='C:\Test\Happ\core\xray.exe'
    }
    $p=@(Get-KsRulePlan $s -SystemRoot $env:SystemRoot)
    Assert-True ($p.Count -eq 9) 'nine rules'
    Assert-True (@($p.Name | Sort-Object -Unique).Count -eq 9) 'unique names'
    Assert-KsSet 'rule names' @('TUN','XRAY','LAN','RDP-TCP','RDP-UDP','DHCP-OUT','DHCP-IN','DNS-BLOCK-TCP','DNS-BLOCK-UDP' | ForEach-Object { 'VPNLAB-KS-GPO-'+$_ }) @($p.Name)
    $x=@($p | Where-Object Name -eq 'VPNLAB-KS-GPO-XRAY')[0]
    Assert-True ($x.Direction -eq 'Outbound' -and $x.Action -eq 'Allow' -and $x.Program -eq $s.XrayPath -and $x.Protocol -eq 'TCP') 'XRAY program/protocol'
    Assert-KsSet 'XRAY interface' @($s.EthernetAlias) @($x.InterfaceAlias)
    Assert-KsSet 'XRAY remote address' @($s.VpnEndpoint) @($x.RemoteAddress)
    Assert-KsSet 'XRAY remote port' @('443') @($x.RemotePort)
    $lan=@($p | Where-Object Name -eq 'VPNLAB-KS-GPO-LAN')[0]
    Assert-KsSet 'LAN scope' @($s.LanCidr) @($lan.RemoteAddress)
    $t=@($p | Where-Object Name -eq 'VPNLAB-KS-GPO-TUN')[0]
    Assert-KsSet 'TUN alias' @($s.TunAlias) @($t.InterfaceAlias)
    $dh=@($p | Where-Object Name -eq 'VPNLAB-KS-GPO-DHCP-OUT')[0]
    Assert-KsSet 'DHCP targets' @('192.0.2.1','255.255.255.255') @($dh.RemoteAddress)
    Assert-True ($dh.Service -eq 'Dhcp' -and $dh.Protocol -eq 'UDP') 'DHCP service/protocol'
    foreach ($proto in @('TCP','UDP')) {
        $d=@($p | Where-Object Name -eq ('VPNLAB-KS-GPO-DNS-BLOCK-'+$proto))[0]
        Assert-True ($d.Direction -eq 'Outbound' -and $d.Action -eq 'Block' -and $d.Protocol -eq $proto -and $d.InterfaceAlias -eq $s.EthernetAlias) "DNS $proto block"
        Assert-KsSet "DNS $proto port" @('53') @($d.RemotePort)
        $rdp=@($p | Where-Object Name -eq ('VPNLAB-KS-GPO-RDP-'+$proto))[0]
        Assert-True ($rdp.Direction -eq 'Inbound' -and $rdp.Service -eq 'TermService' -and $rdp.Protocol -eq $proto) "RDP $proto scope"
        Assert-KsSet "RDP $proto port" @('3389') @($rdp.LocalPort)
        Assert-KsSet "RDP $proto LAN" @($s.LanCidr) @($rdp.RemoteAddress)
    }
    Assert-True ((Get-KsNetwork24 '192.0.2.123') -eq '192.0.2.0/24') 'network /24'
    Assert-KsSet 'host normalization' @('192.0.2.1') @('192.0.2.1/32') -Address
    Assert-KsSet 'subnet normalization' @('192.0.2.0/24') @('192.0.2.0/255.255.255.0') -Address
    Assert-Rejected { ConvertTo-KsIPv4 '192.0.2.999' } 'malformed IPv4'
    Assert-Rejected { ConvertTo-KsIPv4 '192.0.002.1' } 'noncanonical IPv4'
    Assert-Rejected { Assert-KsSet 'extra allow' @('192.0.2.1') @('192.0.2.1','Any') } 'broadened address'
    Assert-Rejected { Assert-KsSet 'missing port' @('443') @('Any') } 'broadened port'
    Assert-Rejected { Read-KsSettings (Join-Path $dir 'settings.example.json') } 'example cannot authorize plan'
    # Synthetic reproduction of the second PC: miniports Up but no L3 state.
    $adapters=@(
        [pscustomobject]@{Name='Ethernet-test';Status='Up';InterfaceIndex=10;HardwareInterface=$true;InterfaceDescription='Fixture Ethernet'}
        [pscustomobject]@{Name='happ-xray';Status='Up';InterfaceIndex=41;HardwareInterface=$false;InterfaceDescription='Happ Tunnel'}
        [pscustomobject]@{Name='Fixture monitor';Status='Up';InterfaceIndex=16;HardwareInterface=$false;InterfaceDescription='WAN Miniport (Network Monitor)'}
        [pscustomobject]@{Name='Fixture IPv4';Status='Up';InterfaceIndex=13;HardwareInterface=$false;InterfaceDescription='WAN Miniport (IP)'}
        [pscustomobject]@{Name='Fixture IPv6';Status='Up';InterfaceIndex=3;HardwareInterface=$false;InterfaceDescription='WAN Miniport (IPv6)'}
    )
    $devices=@(
        [pscustomobject]@{InterfaceIndex=41;ServiceName='wintun';PNPDeviceID='SWD\WINTUN\{00000000-0000-0000-0000-000000000001}'}
        [pscustomobject]@{InterfaceIndex=16;ServiceName='NdisWan';PNPDeviceID='SWD\MSRRAS\MS_NDISWANBH'}
        [pscustomobject]@{InterfaceIndex=13;ServiceName='NdisWan';PNPDeviceID='SWD\MSRRAS\MS_NDISWANIP'}
        [pscustomobject]@{InterfaceIndex=3;ServiceName='NdisWan';PNPDeviceID='SWD\MSRRAS\MS_NDISWANIPV6'}
    )
    Assert-KsAdapterCompatibility -Settings $s -Adapters $adapters -Devices $devices -Addresses @() -Routes @() -IpInterfaces @()
    Write-Host 'PASS verified Wintun and three inert RRAS miniports'
    Assert-KsAdapterCompatibility -Settings $s -Adapters @($adapters | Where-Object Name -ne 'happ-xray') -Devices $devices -Addresses @() -Routes @() -IpInterfaces @()
    Write-Host 'PASS inert miniports with TUN absent'
    foreach ($index in @(16,13,3)) {
        $state=@([pscustomobject]@{InterfaceIndex=$index})
        Assert-Rejected { Assert-KsAdapterCompatibility -Settings $s -Adapters $adapters -Devices $devices -Addresses $state -Routes @() -IpInterfaces @() } "miniport with IP rejected: $index"
        Assert-Rejected { Assert-KsAdapterCompatibility -Settings $s -Adapters $adapters -Devices $devices -Addresses @() -Routes $state -IpInterfaces @() } "miniport with route rejected: $index"
        Assert-Rejected { Assert-KsAdapterCompatibility -Settings $s -Adapters $adapters -Devices $devices -Addresses @() -Routes @() -IpInterfaces $state } "miniport with IP interface rejected: $index"
    }
    $extra=[pscustomobject]@{Name='Unknown';Status='Up';InterfaceIndex=99;HardwareInterface=$false;InterfaceDescription='Unknown'}
    Assert-Rejected { Assert-KsAdapterCompatibility -Settings $s -Adapters @($adapters+$extra) -Devices $devices -Addresses @() -Routes @() -IpInterfaces @() } 'unknown adapter rejected'
    $devices[2].PNPDeviceID='SWD\OTHER\UNVERIFIED'
    Assert-Rejected { Assert-KsAdapterCompatibility -Settings $s -Adapters $adapters -Devices $devices -Addresses @() -Routes @() -IpInterfaces @() } 'miniport description alone insufficient'
    $devices[2].PNPDeviceID='SWD\MSRRAS\MS_NDISWANIP'
    $devices[0].ServiceName='other'
    Assert-Rejected { Assert-KsAdapterCompatibility -Settings $s -Adapters $adapters -Devices $devices -Addresses @() -Routes @() -IpInterfaces @() } 'TUN alias alone insufficient'
    $devices[0].ServiceName='wintun'
    Write-Host 'RULEPLAN_SELFTEST=PASS'
    Write-Host 'LIVE_WINDOWS_POLICY_TEST=NOT_PERFORMED'
}
finally {
    Write-Host ''
    Write-Host '======== END: VPNKS-INSTALL-03-RULEPLAN-SELFTEST ========' -ForegroundColor Green
}
