# Shared read-only library. Not an executable entry point.
# Windows PowerShell 5.1; policy V1.4A-R2.
Set-StrictMode -Version 2.0

function ConvertTo-KsIPv4 {
    param([Parameter(Mandatory)][string]$Value)
    if ($Value -notmatch '^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$') {
        throw "Noncanonical IPv4: $Value"
    }
    $ip = [ipaddress]::Parse($Value)
    if ($ip.AddressFamily -ne 'InterNetwork' -or $ip.ToString() -ne $Value) {
        throw "Invalid IPv4: $Value"
    }
    return $ip.ToString()
}

function Get-KsNetwork24 {
    param([Parameter(Mandatory)][string]$Address)
    $v = ConvertTo-KsIPv4 $Address
    return (($v.Split('.')[0..2] -join '.') + '.0/24')
}

function Assert-KsPublicEndpoint {
    param([string]$Value)
    $ip = ConvertTo-KsIPv4 $Value
    $b = ([ipaddress]$ip).GetAddressBytes()
    if ($b[0] -eq 0 -or $b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -ge 224 -or
        ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or
        ($b[0] -eq 169 -and $b[1] -eq 254) -or
        ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
        ($b[0] -eq 192 -and $b[1] -eq 168) -or
        ($b[0] -eq 192 -and $b[1] -eq 0) -or
        ($b[0] -eq 198 -and $b[1] -in @(18,19)) -or
        $ip -like '198.51.100.*' -or $ip -like '203.0.113.*') {
        throw "Expected fixed public IPv4 (not a documentation/private address): $Value"
    }
}

function Read-KsSettings {
    param([Parameter(Mandatory)][string]$Path)
    $s = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $fields = @('SchemaVersion','HostName','EthernetAlias','EthernetMac','TunAlias','LanCidr','DhcpServer',
                'RdpClient','VpnEndpoint','ExpectedEgress','XrayPath','XraySha256','ConfirmUnmanaged')
    $names = @($s.PSObject.Properties.Name)
    if (@(Compare-Object -ReferenceObject $fields -DifferenceObject $names).Count -ne 0) {
        throw 'Unknown or missing settings fields'
    }
    if ($s.SchemaVersion -ne 1 -or $s.ConfirmUnmanaged -isnot [bool] -or -not $s.ConfirmUnmanaged) {
        throw 'SchemaVersion 1 and explicit unmanaged-PC confirmation required'
    }
    foreach ($n in $fields | Where-Object { $_ -notin @('SchemaVersion','ConfirmUnmanaged') }) {
        if ($s.$n -isnot [string] -or [string]::IsNullOrWhiteSpace($s.$n) -or $s.$n -match '[\x00-\x1f]') {
            throw "Invalid setting: $n"
        }
    }
    if ($s.HostName -notmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,14}$' -or $s.HostName -eq 'REPLACE-LOCALLY') {
        throw 'Specify the actual computer name'
    }
    if ($s.EthernetMac -notmatch '^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$' -or $s.EthernetMac -eq '00-00-00-00-00-00') {
        throw 'Specify the observed MAC of the physical adapter'
    }
    if ($s.EthernetAlias -eq $s.TunAlias -or $s.EthernetAlias -match '[*?\[\]]' -or $s.TunAlias -match '[*?\[\]]') {
        throw 'Distinct literal adapter names required'
    }
    if ($s.TunAlias -ne 'happ-xray') { throw 'Only the known Happ Xray TUN alias is supported in this candidate' }
    if ($s.LanCidr -notmatch '^(.+)/24$') { throw 'Only IPv4 LAN /24 supported' }
    $network = ConvertTo-KsIPv4 $Matches[1]
    if ((Get-KsNetwork24 $network) -ne $s.LanCidr -or $network -like '192.0.2.*') {
        throw 'Specify the actual canonical LAN network /24'
    }
    if ($network -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)') {
        throw 'Only RFC1918 LAN networks are supported'
    }
    foreach ($n in @('DhcpServer','RdpClient')) {
        $ip = ConvertTo-KsIPv4 $s.$n
        if ((Get-KsNetwork24 $ip) -ne $s.LanCidr -or $ip.Split('.')[3] -in @('0','255')) {
            throw "$n must be a host in the approved LAN /24"
        }
    }
    Assert-KsPublicEndpoint $s.VpnEndpoint
    Assert-KsPublicEndpoint $s.ExpectedEgress
    if ((Get-KsNetwork24 $s.VpnEndpoint) -eq $s.LanCidr -or (Get-KsNetwork24 $s.ExpectedEgress) -eq $s.LanCidr) {
        throw 'WAN endpoint/egress must not be in the allowed LAN'
    }
    if ($s.XrayPath -notmatch '^[A-Za-z]:\\[^*?\[\]]+\\xray\.exe$' -or $s.XraySha256 -notmatch '^[A-Fa-f0-9]{64}$') {
        throw 'Absolute Xray executable path and SHA256 required'
    }
    return $s
}

function Assert-KsWindows {
    if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or
        -not [Environment]::Is64BitProcess -or -not [Environment]::Is64BitOperatingSystem) {
        throw 'Use elevated 64-bit Windows PowerShell 5.1'
    }
    $who = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $who.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator required' }
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if ($os.ProductType -ne 1 -or $os.OperatingSystemSKU -ne 48 -or [int]$os.BuildNumber -lt 22000 -or
        $cs.PartOfDomain -or $cs.Domain -ne 'WORKGROUP' -or
        @(Get-CimInstance Win32_Processor | Where-Object { $_.Architecture -ne 9 }).Count -ne 0) {
        throw 'Supported scope: Windows 11 Pro x64, WORKGROUP only'
    }
    foreach ($name in @('BFE','MpsSvc','Schedule')) {
        if ((Get-Service -Name $name -ErrorAction Stop).Status -ne 'Running') { throw "Required service unavailable: $name" }
    }
    # gpsvc is trigger-start capable; instantaneous Running is not required.
}

function Get-KsInventory {
    $physical = @(Get-NetAdapter -Physical | Select-Object Name,Status,MacAddress,InterfaceIndex,InterfaceDescription)
    $adapters = @(Get-NetAdapter -IncludeHidden | Select-Object Name,Status,MacAddress,InterfaceIndex,HardwareInterface,InterfaceDescription)
    $ip = @(Get-NetIPAddress | Select-Object InterfaceAlias,InterfaceIndex,AddressFamily,IPAddress,PrefixLength,AddressState)
    $routes = @(Get-NetRoute | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','::/0') } |
        Select-Object InterfaceAlias,InterfaceIndex,AddressFamily,NextHop,RouteMetric)
    $xray = @(Get-CimInstance Win32_Process -Filter "Name='xray.exe'" | Select-Object ProcessId,ExecutablePath)
    $physicalConfigs=@(Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object {
        $_.InterfaceIndex -in @($physical.InterfaceIndex) -and $_.IPEnabled
    } | Select-Object InterfaceIndex,DHCPEnabled,DHCPServer,DefaultIPGateway,IPAddress,IPSubnet)
    $hashes=@(foreach ($path in @($xray.ExecutablePath | Where-Object { $_ } | Sort-Object -Unique)) {
        [pscustomobject]@{Path=$path;SHA256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash}
    })
    $connections = @(Get-NetTCPConnection -State Established -ErrorAction Stop)
    $ids = @($xray | ForEach-Object { $_.ProcessId })
    $rp = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name PortNumber).PortNumber
    $gp = @(Get-NetFirewallProfile -PolicyStore localhost | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,AllowLocalFirewallRules,LogBlocked)
    $ap = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,AllowLocalFirewallRules,LogBlocked)
    $gr = @(Get-NetFirewallRule -PolicyStore localhost)
    [pscustomobject]@{
        HostName=$env:COMPUTERNAME; PhysicalAdapters=$physical; Adapters=$adapters; Addresses=$ip
        DefaultRoutes=$routes; PhysicalNetworkConfiguration=$physicalConfigs; XrayProcesses=$xray; ObservedXrayHashes=$hashes
        EndpointCandidates=@($connections | Where-Object { $_.OwningProcess -in $ids } |
            Select-Object OwningProcess,LocalAddress,LocalPort,RemoteAddress,RemotePort)
        RdpPort=$rp; RdpSessions=@($connections | Where-Object { $_.LocalPort -eq $rp } | Select-Object LocalAddress,RemoteAddress)
        LocalProfiles=$gp; ActiveProfiles=$ap; LocalGpoRuleNames=@($gr | ForEach-Object { $_.Name })
    }
}

# Permit only the three observed inert Windows RRAS miniports, never by alias alone.
function Assert-KsAdapterCompatibility {
    param($Settings,[object[]]$Adapters,[object[]]$Devices,[object[]]$Addresses,[object[]]$Routes,[object[]]$IpInterfaces)
    $up=@($Adapters | Where-Object { $_.Status -eq 'Up' })
    $tun=@($up | Where-Object { $_.Name -eq $Settings.TunAlias })
    if ($tun.Count -gt 1) { throw 'Ambiguous TUN identity' }
    if ($tun.Count -eq 1) {
        $id=$tun[0].InterfaceIndex
        $device=@($Devices | Where-Object { $_.InterfaceIndex -eq $id })
        if ($tun[0].HardwareInterface -ne $false -or $device.Count -ne 1 -or
            $device[0].ServiceName -ne 'wintun' -or
            $device[0].PNPDeviceID -notmatch '^SWD\\WINTUN\\\{[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}
    param($Settings,[ValidateSet('ON','OFF','ANY')][string]$Expected='ANY')
    $s=$Settings
    if ($env:COMPUTERNAME -ne $s.HostName) { throw 'Host name mismatch' }
    $physical=@(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' })
    if ($physical.Count -ne 1 -or $physical[0].Name -ne $s.EthernetAlias -or $physical[0].MacAddress -ne $s.EthernetMac) {
        throw 'Exactly one approved active physical adapter required'
    }
    $nic=$physical[0]
    $ips=@(Get-NetIPAddress -InterfaceIndex $nic.InterfaceIndex -AddressFamily IPv4 | Where-Object { $_.AddressState -eq 'Preferred' })
    if ($ips.Count -ne 1 -or $ips[0].PrefixLength -ne 24 -or (Get-KsNetwork24 $ips[0].IPAddress) -ne $s.LanCidr) {
        throw 'Physical IPv4 or prefix mismatch'
    }
    if ($ips[0].IPAddress -in @($s.DhcpServer,$s.RdpClient)) { throw 'DHCP server/RDP client cannot be the local address' }
    $cfg=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex=$($nic.InterfaceIndex) AND IPEnabled=TRUE")
    if ($cfg.Count -ne 1 -or -not $cfg[0].DHCPEnabled -or $cfg[0].DHCPServer -ne $s.DhcpServer) {
        throw 'DHCP server/address mode mismatch'
    }
    $gw=@($cfg[0].DefaultIPGateway | Where-Object { $_ -match '^\d+\.' })
    if ($gw.Count -ne 1 -or (Get-KsNetwork24 $gw[0]) -ne $s.LanCidr) { throw 'Approved LAN gateway not uniquely determined' }
    $v4routes=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0')
    if (@($v4routes | Where-Object { $_.InterfaceIndex -eq $nic.InterfaceIndex -and $_.NextHop -eq $gw[0] }).Count -ne 1 -or
        @($v4routes | Where-Object { $_.InterfaceAlias -notin @($s.EthernetAlias,$s.TunAlias) }).Count -ne 0) {
        throw 'Unexpected IPv4 default route'
    }
    if (@(Get-NetRoute -AddressFamily IPv6 | Where-Object { $_.DestinationPrefix -eq '::/0' }).Count -ne 0) {
        throw 'Active IPv6 default route outside first-version compatibility scope'
    }
    $adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
    $devices=@(Get-CimInstance Win32_NetworkAdapter -ErrorAction Stop)
    $allAddresses=@(Get-NetIPAddress -ErrorAction Stop)
    $allRoutes=@(Get-NetRoute -ErrorAction Stop)
    $ipInterfaces=@(Get-NetIPInterface -ErrorAction Stop)
    Assert-KsAdapterCompatibility -Settings $s -Adapters $adapters -Devices $devices -Addresses $allAddresses -Routes $allRoutes -IpInterfaces $ipInterfaces
    $tun=@($adapters | Where-Object { $_.Name -eq $s.TunAlias -and $_.Status -eq 'Up' })
    if ((Get-FileHash -LiteralPath $s.XrayPath -Algorithm SHA256).Hash -ne $s.XraySha256) { throw 'Xray binary hash mismatch' }
    $cores=@(Get-CimInstance Win32_Process -Filter "Name='xray.exe'")
    if ($Expected -eq 'ON') {
        if ($tun.Count -ne 1 -or $cores.Count -ne 1 -or $cores[0].ExecutablePath -ne $s.XrayPath) {
            throw 'Expected Happ TUN/Xray not ready'
        }
        if (@(Get-NetTCPConnection -State Established | Where-Object {
            $_.OwningProcess -eq $cores[0].ProcessId -and $_.RemoteAddress -eq $s.VpnEndpoint -and $_.RemotePort -eq 443
        }).Count -lt 1) { throw 'Expected established Xray TCP/443 endpoint connection not found' }
    } elseif ($Expected -eq 'OFF') {
        if ($tun.Count -ne 0 -or $cores.Count -ne 0) { throw 'Declared OFF not confirmed: TUN or Xray still active' }
    }
    $rp=(Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name PortNumber).PortNumber
    if ($rp -ne 3389) { throw 'Nonstandard RDP port unsupported in v1 scope' }
    if (@(Get-NetTCPConnection -LocalPort 3389 -State Established -ErrorAction Stop | Where-Object {
        $_.LocalAddress -eq $ips[0].IPAddress -and $_.RemoteAddress -eq $s.RdpClient
    }).Count -lt 1) { throw 'Expected established LAN RDP session missing' }
    [pscustomobject]@{ LocalIPv4=$ips[0].IPAddress; Gateway=$gw[0]; InterfaceIndex=$nic.InterfaceIndex; Expected=$Expected }
}

function Assert-KsCleanBaseline {
    $g=@(Get-NetFirewallProfile -PolicyStore localhost)
    $a=@(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($g.Count -ne 3 -or $a.Count -ne 3 -or
        @(Get-NetFirewallRule -PolicyStore localhost).Count -ne 0 -or
        @($g | Where-Object {
            $_.DefaultOutboundAction -ne 'NotConfigured' -or $_.AllowLocalFirewallRules -ne 'NotConfigured' -or $_.LogBlocked -ne 'NotConfigured'
        }).Count -ne 0 -or
        @($a | Where-Object {
            $_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block' -or
            $_.DefaultOutboundAction -ne 'Allow' -or $_.AllowLocalFirewallRules -ne 'True'
        }).Count -ne 0) {
        throw 'Clean compatible baseline not established; no changes permitted'
    }
    $unexpected=@(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore | Where-Object {
        $_.Name -like 'VPNLAB-KS-GPO-*' -or ($_.Enabled -eq 'True' -and $_.PolicyStoreSourceType -eq 'GroupPolicy')
    })
    if ($unexpected.Count -ne 0) { throw 'Existing project or other enabled GPO firewall rules detected' }
}

function New-KsRuleSpec {
    param([string]$Suffix,[string]$Direction,[string]$Action,[string]$Alias,
          [string]$Protocol='Any',[string[]]$LocalPort=@('Any'),[string[]]$RemotePort=@('Any'),
          [string[]]$RemoteAddress=@('Any'),[string]$Program='Any',[string]$Service='Any')
    [pscustomobject]@{
        Name=('VPNLAB-KS-GPO-'+$Suffix); Direction=$Direction; Action=$Action
        InterfaceAlias=$Alias; Protocol=$Protocol; LocalPort=$LocalPort; RemotePort=$RemotePort
        LocalAddress=@('Any'); RemoteAddress=$RemoteAddress; Program=$Program; Service=$Service
        Profile='Any'; Enabled='True'; InterfaceType='Any'
    }
}

function Get-KsRulePlan {
    param($Settings,[string]$SystemRoot=$env:SystemRoot)
    $s=$Settings
    $nic=$s.EthernetAlias
    $svchost=Join-Path $SystemRoot 'System32\svchost.exe'
    New-KsRuleSpec -Suffix TUN -Direction Outbound -Action Allow -Alias $s.TunAlias
    New-KsRuleSpec -Suffix XRAY -Direction Outbound -Action Allow -Alias $nic -Protocol TCP -RemotePort 443 -RemoteAddress $s.VpnEndpoint -Program $s.XrayPath
    New-KsRuleSpec -Suffix LAN -Direction Outbound -Action Allow -Alias $nic -RemoteAddress $s.LanCidr
    foreach ($proto in @('TCP','UDP')) {
        New-KsRuleSpec -Suffix "RDP-$proto" -Direction Inbound -Action Allow -Alias $nic -Protocol $proto -LocalPort 3389 -RemoteAddress $s.LanCidr -Service TermService
    }
    New-KsRuleSpec -Suffix DHCP-OUT -Direction Outbound -Action Allow -Alias $nic -Protocol UDP -LocalPort 68 -RemotePort 67 -RemoteAddress @($s.DhcpServer,'255.255.255.255') -Program $svchost -Service Dhcp
    New-KsRuleSpec -Suffix DHCP-IN -Direction Inbound -Action Allow -Alias $nic -Protocol UDP -LocalPort 68 -RemotePort 67 -RemoteAddress $s.DhcpServer -Program $svchost -Service Dhcp
    foreach ($proto in @('TCP','UDP')) {
        New-KsRuleSpec -Suffix "DNS-BLOCK-$proto" -Direction Outbound -Action Block -Alias $nic -Protocol $proto -RemotePort 53
    }
}

function ConvertTo-KsAddressToken {
    param([string]$Value)
    # NetSecurity may return a host /32 or dotted mask for the same subnet.
    if ($Value -match '^(.+)/(32|255\.255\.255\.255)$') { return (ConvertTo-KsIPv4 $Matches[1]) }
    if ($Value -match '^(.+)/255\.255\.255\.0$') { return ((ConvertTo-KsIPv4 $Matches[1])+'/24') }
    return $Value
}

function Assert-KsSet {
    param([string]$Label,[string[]]$Expected,[string[]]$Actual,[switch]$Address)
    if ($Address) {
        $Expected=@($Expected | ForEach-Object { ConvertTo-KsAddressToken $_ })
        $Actual=@($Actual | ForEach-Object { ConvertTo-KsAddressToken $_ })
    }
    $e=@($Expected | Sort-Object -Unique)
    $a=@($Actual | Sort-Object -Unique)
    if ($e.Count -eq 0 -or $a.Count -eq 0 -or @(Compare-Object -ReferenceObject $e -DifferenceObject $a).Count -ne 0) {
        throw "Filter mismatch ($Label): expected [$($e -join ',')], actual [$($a -join ',')]"
    }
}

function Assert-KsRuleFilters {
    param($Rule,$Spec,[switch]$Effective)
    $n=$Spec.Name
    foreach ($field in @('Name','Enabled','Direction','Action','Profile')) {
        if ([string]$Rule.$field -ne [string]$Spec.$field) { throw "Rule field mismatch ($n / $field)" }
    }
    if ($Effective -and $Rule.PolicyStoreSourceType -ne 'GroupPolicy') { throw "Not a GPO rule: $n" }
    $addr=Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $Rule
    $port=Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule
    $app=Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $Rule
    $svc=Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $Rule
    $iface=Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $Rule
    $itype=Get-NetFirewallInterfaceTypeFilter -AssociatedNetFirewallRule $Rule
    foreach ($filter in @($addr,$port,$app,$svc,$iface,$itype)) {
        if (@($filter).Count -ne 1 -or $null -eq $filter) { throw "Filter missing or ambiguous: $n" }
    }
    Assert-KsSet "$n local address" $Spec.LocalAddress @($addr.LocalAddress) -Address
    Assert-KsSet "$n remote address" $Spec.RemoteAddress @($addr.RemoteAddress) -Address
    $proto=[string]$port.Protocol
    if ($proto -eq '6') { $proto='TCP' }
    if ($proto -eq '17') { $proto='UDP' }
    if ($proto -eq '256') { $proto='Any' }
    Assert-KsSet "$n protocol" @($Spec.Protocol) @($proto)
    Assert-KsSet "$n local port" $Spec.LocalPort @($port.LocalPort)
    Assert-KsSet "$n remote port" $Spec.RemotePort @($port.RemotePort)
    Assert-KsSet "$n interface" @($Spec.InterfaceAlias) @($iface.InterfaceAlias)
    Assert-KsSet "$n interface type" @($Spec.InterfaceType) @($itype.InterfaceType)
    Assert-KsSet "$n program" @($Spec.Program) @([Environment]::ExpandEnvironmentVariables([string]$app.Program))
    Assert-KsSet "$n service" @($Spec.Service) @($svc.Service)
    # Package restriction, edge traversal and security fields are reserved for the
    # next validation revision. Do not equate this scoped comparison with WFP proof.
}

function Assert-KsPreparedRules {
    param($Settings)
    $plan=@(Get-KsRulePlan $Settings)
    $local=@(Get-NetFirewallRule -PolicyStore localhost)
    $active=@(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore)
    $ks=@($active | Where-Object { $_.Name -like 'VPNLAB-KS-GPO-*' })
    if ($local.Count -ne 9 -or $ks.Count -ne 9) { throw 'Exactly nine local/effective project rules required' }
    foreach ($spec in $plan) {
        $l=@($local | Where-Object { $_.Name -eq $spec.Name })
        $e=@($ks | Where-Object { $_.Name -eq $spec.Name })
        if ($l.Count -ne 1 -or $e.Count -ne 1) { throw "Rule not unique: $($spec.Name)" }
        Assert-KsRuleFilters $l[0] $spec
        Assert-KsRuleFilters $e[0] $spec -Effective
    }
    return $plan
}

function Assert-KsPolicy {
    param($Settings)
    $plan=@(Get-KsRulePlan $Settings)
    $g=@(Get-NetFirewallProfile -PolicyStore localhost)
    $a=@(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($g.Count -ne 3 -or $a.Count -ne 3 -or @($g | Where-Object {
        $_.DefaultOutboundAction -ne 'Block' -or $_.AllowLocalFirewallRules -ne 'False' -or $_.LogBlocked -ne 'True'
    }).Count -ne 0 -or @($a | Where-Object {
        $_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block' -or $_.DefaultOutboundAction -ne 'Block' -or
        $_.AllowLocalFirewallRules -ne 'False' -or $_.LogBlocked -ne 'True'
    }).Count -ne 0) { throw 'Strict GPO profile mismatch' }
    $null=Assert-KsPreparedRules $Settings
    $active=@(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore)
    $unexpected=@($active | Where-Object {
        $_.Enabled -eq 'True' -and $_.Name -notlike 'VPNLAB-KS-GPO-*' -and
        ($_.PolicyStoreSourceType -eq 'GroupPolicy' -or
          ($_.Direction -eq 'Outbound' -and $_.Action -eq 'Allow' -and $_.EnforcementStatus -contains 'Enforced'))
    })
    if ($unexpected.Count -ne 0) { throw 'Unexpected effective or GPO rule(s)' }
    return $plan
}

Export-ModuleMember -Function Read-KsSettings,Assert-KsWindows,Get-KsInventory,Assert-KsHostConfig,Assert-KsAdapterCompatibility,Assert-KsCleanBaseline,Get-KsRulePlan,Assert-KsPreparedRules,Assert-KsPolicy,ConvertTo-KsIPv4,Get-KsNetwork24,Assert-KsSet
) {
            throw 'Unexpected TUN driver identity'
        }
    }
    $known=@{
        'WAN Miniport (Network Monitor)'='SWD\MSRRAS\MS_NDISWANBH'
        'WAN Miniport (IP)'='SWD\MSRRAS\MS_NDISWANIP'
        'WAN Miniport (IPv6)'='SWD\MSRRAS\MS_NDISWANIPV6'
    }
    foreach ($adapter in @($up | Where-Object { $_.Name -notin @($Settings.EthernetAlias,$Settings.TunAlias) })) {
        $id=$adapter.InterfaceIndex
        $device=@($Devices | Where-Object { $_.InterfaceIndex -eq $id })
        $description=[string]$adapter.InterfaceDescription
        if ($adapter.HardwareInterface -ne $false -or -not $known.ContainsKey($description) -or
            $device.Count -ne 1 -or $device[0].ServiceName -ne 'NdisWan' -or
            $device[0].PNPDeviceID -ne $known[$description] -or
            @($Addresses | Where-Object { $_.InterfaceIndex -eq $id }).Count -ne 0 -or
            @($Routes | Where-Object { $_.InterfaceIndex -eq $id }).Count -ne 0 -or
            @($IpInterfaces | Where-Object { $_.InterfaceIndex -eq $id }).Count -ne 0) {
            throw "Unexpected active adapter or routed miniport: $($adapter.Name)"
        }
        Write-Host "INERT_RRAS_MINIPORT_VERIFIED=$description"
    }
}

function Assert-KsHostConfig {
    param($Settings,[ValidateSet('ON','OFF','ANY')][string]$Expected='ANY')
    $s=$Settings
    if ($env:COMPUTERNAME -ne $s.HostName) { throw 'Host name mismatch' }
    $physical=@(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' })
    if ($physical.Count -ne 1 -or $physical[0].Name -ne $s.EthernetAlias -or $physical[0].MacAddress -ne $s.EthernetMac) {
        throw 'Exactly one approved active physical adapter required'
    }
    $nic=$physical[0]
    $ips=@(Get-NetIPAddress -InterfaceIndex $nic.InterfaceIndex -AddressFamily IPv4 | Where-Object { $_.AddressState -eq 'Preferred' })
    if ($ips.Count -ne 1 -or $ips[0].PrefixLength -ne 24 -or (Get-KsNetwork24 $ips[0].IPAddress) -ne $s.LanCidr) {
        throw 'Physical IPv4 or prefix mismatch'
    }
    if ($ips[0].IPAddress -in @($s.DhcpServer,$s.RdpClient)) { throw 'DHCP server/RDP client cannot be the local address' }
    $cfg=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex=$($nic.InterfaceIndex) AND IPEnabled=TRUE")
    if ($cfg.Count -ne 1 -or -not $cfg[0].DHCPEnabled -or $cfg[0].DHCPServer -ne $s.DhcpServer) {
        throw 'DHCP server/address mode mismatch'
    }
    $gw=@($cfg[0].DefaultIPGateway | Where-Object { $_ -match '^\d+\.' })
    if ($gw.Count -ne 1 -or (Get-KsNetwork24 $gw[0]) -ne $s.LanCidr) { throw 'Approved LAN gateway not uniquely determined' }
    $v4routes=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0')
    if (@($v4routes | Where-Object { $_.InterfaceIndex -eq $nic.InterfaceIndex -and $_.NextHop -eq $gw[0] }).Count -ne 1 -or
        @($v4routes | Where-Object { $_.InterfaceAlias -notin @($s.EthernetAlias,$s.TunAlias) }).Count -ne 0) {
        throw 'Unexpected IPv4 default route'
    }
    if (@(Get-NetRoute -AddressFamily IPv6 | Where-Object { $_.DestinationPrefix -eq '::/0' }).Count -ne 0) {
        throw 'Active IPv6 default route outside first-version compatibility scope'
    }
    $adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
    $devices=@(Get-CimInstance Win32_NetworkAdapter -ErrorAction Stop)
    $allAddresses=@(Get-NetIPAddress -ErrorAction Stop)
    $allRoutes=@(Get-NetRoute -ErrorAction Stop)
    $ipInterfaces=@(Get-NetIPInterface -ErrorAction Stop)
    Assert-KsAdapterCompatibility -Settings $s -Adapters $adapters -Devices $devices -Addresses $allAddresses -Routes $allRoutes -IpInterfaces $ipInterfaces
    $tun=@($adapters | Where-Object { $_.Name -eq $s.TunAlias -and $_.Status -eq 'Up' })
    if ((Get-FileHash -LiteralPath $s.XrayPath -Algorithm SHA256).Hash -ne $s.XraySha256) { throw 'Xray binary hash mismatch' }
    $cores=@(Get-CimInstance Win32_Process -Filter "Name='xray.exe'")
    if ($Expected -eq 'ON') {
        if ($tun.Count -ne 1 -or $cores.Count -ne 1 -or $cores[0].ExecutablePath -ne $s.XrayPath) {
            throw 'Expected Happ TUN/Xray not ready'
        }
        if (@(Get-NetTCPConnection -State Established | Where-Object {
            $_.OwningProcess -eq $cores[0].ProcessId -and $_.RemoteAddress -eq $s.VpnEndpoint -and $_.RemotePort -eq 443
        }).Count -lt 1) { throw 'Expected established Xray TCP/443 endpoint connection not found' }
    } elseif ($Expected -eq 'OFF') {
        if ($tun.Count -ne 0 -or $cores.Count -ne 0) { throw 'Declared OFF not confirmed: TUN or Xray still active' }
    }
    $rp=(Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name PortNumber).PortNumber
    if ($rp -ne 3389) { throw 'Nonstandard RDP port unsupported in v1 scope' }
    if (@(Get-NetTCPConnection -LocalPort 3389 -State Established -ErrorAction Stop | Where-Object {
        $_.LocalAddress -eq $ips[0].IPAddress -and $_.RemoteAddress -eq $s.RdpClient
    }).Count -lt 1) { throw 'Expected established LAN RDP session missing' }
    [pscustomobject]@{ LocalIPv4=$ips[0].IPAddress; Gateway=$gw[0]; InterfaceIndex=$nic.InterfaceIndex; Expected=$Expected }
}

function Assert-KsCleanBaseline {
    $g=@(Get-NetFirewallProfile -PolicyStore localhost)
    $a=@(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($g.Count -ne 3 -or $a.Count -ne 3 -or
        @(Get-NetFirewallRule -PolicyStore localhost).Count -ne 0 -or
        @($g | Where-Object {
            $_.DefaultOutboundAction -ne 'NotConfigured' -or $_.AllowLocalFirewallRules -ne 'NotConfigured' -or $_.LogBlocked -ne 'NotConfigured'
        }).Count -ne 0 -or
        @($a | Where-Object {
            $_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block' -or
            $_.DefaultOutboundAction -ne 'Allow' -or $_.AllowLocalFirewallRules -ne 'True'
        }).Count -ne 0) {
        throw 'Clean compatible baseline not established; no changes permitted'
    }
    $unexpected=@(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore | Where-Object {
        $_.Name -like 'VPNLAB-KS-GPO-*' -or ($_.Enabled -eq 'True' -and $_.PolicyStoreSourceType -eq 'GroupPolicy')
    })
    if ($unexpected.Count -ne 0) { throw 'Existing project or other enabled GPO firewall rules detected' }
}

function New-KsRuleSpec {
    param([string]$Suffix,[string]$Direction,[string]$Action,[string]$Alias,
          [string]$Protocol='Any',[string[]]$LocalPort=@('Any'),[string[]]$RemotePort=@('Any'),
          [string[]]$RemoteAddress=@('Any'),[string]$Program='Any',[string]$Service='Any')
    [pscustomobject]@{
        Name=('VPNLAB-KS-GPO-'+$Suffix); Direction=$Direction; Action=$Action
        InterfaceAlias=$Alias; Protocol=$Protocol; LocalPort=$LocalPort; RemotePort=$RemotePort
        LocalAddress=@('Any'); RemoteAddress=$RemoteAddress; Program=$Program; Service=$Service
        Profile='Any'; Enabled='True'; InterfaceType='Any'
    }
}

function Get-KsRulePlan {
    param($Settings,[string]$SystemRoot=$env:SystemRoot)
    $s=$Settings
    $nic=$s.EthernetAlias
    $svchost=Join-Path $SystemRoot 'System32\svchost.exe'
    New-KsRuleSpec -Suffix TUN -Direction Outbound -Action Allow -Alias $s.TunAlias
    New-KsRuleSpec -Suffix XRAY -Direction Outbound -Action Allow -Alias $nic -Protocol TCP -RemotePort 443 -RemoteAddress $s.VpnEndpoint -Program $s.XrayPath
    New-KsRuleSpec -Suffix LAN -Direction Outbound -Action Allow -Alias $nic -RemoteAddress $s.LanCidr
    foreach ($proto in @('TCP','UDP')) {
        New-KsRuleSpec -Suffix "RDP-$proto" -Direction Inbound -Action Allow -Alias $nic -Protocol $proto -LocalPort 3389 -RemoteAddress $s.LanCidr -Service TermService
    }
    New-KsRuleSpec -Suffix DHCP-OUT -Direction Outbound -Action Allow -Alias $nic -Protocol UDP -LocalPort 68 -RemotePort 67 -RemoteAddress @($s.DhcpServer,'255.255.255.255') -Program $svchost -Service Dhcp
    New-KsRuleSpec -Suffix DHCP-IN -Direction Inbound -Action Allow -Alias $nic -Protocol UDP -LocalPort 68 -RemotePort 67 -RemoteAddress $s.DhcpServer -Program $svchost -Service Dhcp
    foreach ($proto in @('TCP','UDP')) {
        New-KsRuleSpec -Suffix "DNS-BLOCK-$proto" -Direction Outbound -Action Block -Alias $nic -Protocol $proto -RemotePort 53
    }
}

function ConvertTo-KsAddressToken {
    param([string]$Value)
    # NetSecurity may return a host /32 or dotted mask for the same subnet.
    if ($Value -match '^(.+)/(32|255\.255\.255\.255)$') { return (ConvertTo-KsIPv4 $Matches[1]) }
    if ($Value -match '^(.+)/255\.255\.255\.0$') { return ((ConvertTo-KsIPv4 $Matches[1])+'/24') }
    return $Value
}

function Assert-KsSet {
    param([string]$Label,[string[]]$Expected,[string[]]$Actual,[switch]$Address)
    if ($Address) {
        $Expected=@($Expected | ForEach-Object { ConvertTo-KsAddressToken $_ })
        $Actual=@($Actual | ForEach-Object { ConvertTo-KsAddressToken $_ })
    }
    $e=@($Expected | Sort-Object -Unique)
    $a=@($Actual | Sort-Object -Unique)
    if ($e.Count -eq 0 -or $a.Count -eq 0 -or @(Compare-Object -ReferenceObject $e -DifferenceObject $a).Count -ne 0) {
        throw "Filter mismatch ($Label): expected [$($e -join ',')], actual [$($a -join ',')]"
    }
}

function Assert-KsRuleFilters {
    param($Rule,$Spec,[switch]$Effective)
    $n=$Spec.Name
    foreach ($field in @('Name','Enabled','Direction','Action','Profile')) {
        if ([string]$Rule.$field -ne [string]$Spec.$field) { throw "Rule field mismatch ($n / $field)" }
    }
    if ($Effective -and $Rule.PolicyStoreSourceType -ne 'GroupPolicy') { throw "Not a GPO rule: $n" }
    $addr=Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $Rule
    $port=Get-NetFirewallPortFilter -AssociatedNetFirewallRule $Rule
    $app=Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $Rule
    $svc=Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $Rule
    $iface=Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $Rule
    $itype=Get-NetFirewallInterfaceTypeFilter -AssociatedNetFirewallRule $Rule
    foreach ($filter in @($addr,$port,$app,$svc,$iface,$itype)) {
        if (@($filter).Count -ne 1 -or $null -eq $filter) { throw "Filter missing or ambiguous: $n" }
    }
    Assert-KsSet "$n local address" $Spec.LocalAddress @($addr.LocalAddress) -Address
    Assert-KsSet "$n remote address" $Spec.RemoteAddress @($addr.RemoteAddress) -Address
    $proto=[string]$port.Protocol
    if ($proto -eq '6') { $proto='TCP' }
    if ($proto -eq '17') { $proto='UDP' }
    if ($proto -eq '256') { $proto='Any' }
    Assert-KsSet "$n protocol" @($Spec.Protocol) @($proto)
    Assert-KsSet "$n local port" $Spec.LocalPort @($port.LocalPort)
    Assert-KsSet "$n remote port" $Spec.RemotePort @($port.RemotePort)
    Assert-KsSet "$n interface" @($Spec.InterfaceAlias) @($iface.InterfaceAlias)
    Assert-KsSet "$n interface type" @($Spec.InterfaceType) @($itype.InterfaceType)
    Assert-KsSet "$n program" @($Spec.Program) @([Environment]::ExpandEnvironmentVariables([string]$app.Program))
    Assert-KsSet "$n service" @($Spec.Service) @($svc.Service)
    # Package restriction, edge traversal and security fields are reserved for the
    # next validation revision. Do not equate this scoped comparison with WFP proof.
}

function Assert-KsPreparedRules {
    param($Settings)
    $plan=@(Get-KsRulePlan $Settings)
    $local=@(Get-NetFirewallRule -PolicyStore localhost)
    $active=@(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore)
    $ks=@($active | Where-Object { $_.Name -like 'VPNLAB-KS-GPO-*' })
    if ($local.Count -ne 9 -or $ks.Count -ne 9) { throw 'Exactly nine local/effective project rules required' }
    foreach ($spec in $plan) {
        $l=@($local | Where-Object { $_.Name -eq $spec.Name })
        $e=@($ks | Where-Object { $_.Name -eq $spec.Name })
        if ($l.Count -ne 1 -or $e.Count -ne 1) { throw "Rule not unique: $($spec.Name)" }
        Assert-KsRuleFilters $l[0] $spec
        Assert-KsRuleFilters $e[0] $spec -Effective
    }
    return $plan
}

function Assert-KsPolicy {
    param($Settings)
    $plan=@(Get-KsRulePlan $Settings)
    $g=@(Get-NetFirewallProfile -PolicyStore localhost)
    $a=@(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($g.Count -ne 3 -or $a.Count -ne 3 -or @($g | Where-Object {
        $_.DefaultOutboundAction -ne 'Block' -or $_.AllowLocalFirewallRules -ne 'False' -or $_.LogBlocked -ne 'True'
    }).Count -ne 0 -or @($a | Where-Object {
        $_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block' -or $_.DefaultOutboundAction -ne 'Block' -or
        $_.AllowLocalFirewallRules -ne 'False' -or $_.LogBlocked -ne 'True'
    }).Count -ne 0) { throw 'Strict GPO profile mismatch' }
    $null=Assert-KsPreparedRules $Settings
    $active=@(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore)
    $unexpected=@($active | Where-Object {
        $_.Enabled -eq 'True' -and $_.Name -notlike 'VPNLAB-KS-GPO-*' -and
        ($_.PolicyStoreSourceType -eq 'GroupPolicy' -or
          ($_.Direction -eq 'Outbound' -and $_.Action -eq 'Allow' -and $_.EnforcementStatus -contains 'Enforced'))
    })
    if ($unexpected.Count -ne 0) { throw 'Unexpected effective or GPO rule(s)' }
    return $plan
}

Export-ModuleMember -Function Read-KsSettings,Assert-KsWindows,Get-KsInventory,Assert-KsHostConfig,Assert-KsCleanBaseline,Get-KsRulePlan,Assert-KsPreparedRules,Assert-KsPolicy,ConvertTo-KsIPv4,Get-KsNetwork24,Assert-KsSet
