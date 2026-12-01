& {
    Write-Host "******** START: VPNLAB-WIN02-07-PCAPNG-ANALYZER-V03-PORTABLE ********" -ForegroundColor Red
    try {
        $ErrorActionPreference = 'Stop'
        Write-Host ""

        Write-Host "=== 1. HOST AND TIME ==="

        # Portable adaptation of the A/B-tested original.
        # Windows PowerShell 5.1; read-only; no automatic security acceptance.
        $cfg = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'analyzer.local.json') -Raw | ConvertFrom-Json
        if ([string]::IsNullOrWhiteSpace($cfg.HostName) -or $env:COMPUTERNAME -ne $cfg.HostName) {
            throw "Unexpected host; configure analyzer.local.json locally"
        }
        Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'
        $localMAC = ([string]$cfg.LocalMAC).Replace(':','-').ToUpperInvariant()
        $localIP = [string]$cfg.LocalIPv4
        $vpnIP = [string]$cfg.VpnEndpointIPv4
        $lanPrefix = [string]$cfg.LanPrefix
        $nic = [string]$cfg.EthernetAlias
        $mode = [string]$cfg.Mode
        if ($mode -notin @('Regression','Analyze')) { throw "Invalid Mode" }
        if ($localMAC -notmatch '^(?:[0-9A-F]{2}-){5}[0-9A-F]{2}$' -or
            $localMAC -eq '00-00-00-00-00-00') { throw "Invalid LocalMAC" }
        foreach ($ipValue in @($localIP,$vpnIP)) {
            $parsed = [ipaddress]::Parse($ipValue)
            if ($parsed.AddressFamily -ne 'InterNetwork' -or
                $parsed.ToString() -ne $ipValue -or
                $ipValue -match '^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)') {
                throw "Supply real canonical IPv4 values locally"
            }
        }
        if ($lanPrefix -ne $localIP.Substring(0,$localIP.LastIndexOf('.')+1)) {
            throw "LocalIPv4 and LAN /24 prefix mismatch"
        }
        $adapter = Get-NetAdapter -Name $nic
        if (-not $adapter.HardwareInterface -or $adapter.MacAddress -ne $localMAC) {
            throw "Physical adapter identity mismatch"
        }
        Write-Host "MODE=$mode"
        Write-Host "DIRECTION_METHOD=MAC_PLUS_EPB_WHEN_AVAILABLE"
        $root = Join-Path $env:ProgramData 'VPN-LAB-WIN-02\security-audit'
        if ($mode -eq 'Regression') {
            $captures = @(
                @{
                    Name = 'A-POSITIVE-CONTROL'
                    Path = Join-Path $root `
                        '01-positive-control\20261201-173207\positive-control.pcapng'
                    Hash = '02EB0223CCB4A1D19AEFB35149135B85A3A778D8D917B353C15C8BA396056C28'
                    Size = 53060
                    Count = 411
                    ExpectedTX = 211
                    ExpectedLAN = 145
                    ExpectedVPN = 0
                    ExpectedLSO = 0
                    ExpectedWAN = 66
                    ExpectedDNS = 17
                },
                @{
                    Name = 'B-HAPP-BASELINE'
                    Path = Join-Path $root `
                        '02-vpn-without-killswitch\20261201-173552\happ-baseline.pcapng'
                    Hash = '75B73CC9F86AB0393F0887BC9BA3348648A441F5E7E7F50B67CE94E59EBDB86E'
                    Size = 117868
                    Count = 948
                    ExpectedTX = 389
                    ExpectedLAN = 260
                    ExpectedVPN = 121
                    ExpectedLSO = 8
                    ExpectedWAN = 0
                    ExpectedDNS = 0
                }
            )
        }
        else {
            if ($null -eq $cfg.Captures -or @($cfg.Captures).Count -eq 0) { throw "No capture manifests" }
            $captures = @(
                foreach ($entry in $cfg.Captures) {
                    if ([string]::IsNullOrWhiteSpace($entry.Name) -or
                        $entry.Hash -notmatch '^[A-Fa-f0-9]{64}$' -or
                        [long]$entry.Size -le 0 -or [long]$entry.Count -le 0) {
                        throw "Invalid capture manifest"
                    }
                    if ($entry.Path -notmatch '^[A-Za-z]:\\' -or
                        [IO.Path]::GetExtension([string]$entry.Path) -ne '.pcapng') {
                        throw "Use a local absolute PCAPNG path"
                    }
                    $path = [IO.Path]::GetFullPath([string]$entry.Path)
                    if (-not $path.StartsWith(($root.TrimEnd('\') + '\'),[StringComparison]::OrdinalIgnoreCase)) {
                        throw "Capture must be within the local security-audit directory"
                    }
                    @{
                        Name = [string]$entry.Name
                        Path = $path
                        Hash = [string]$entry.Hash
                        Size = [long]$entry.Size
                        Count = [long]$entry.Count
                    }
                }
            )
        }

        Write-Host "=== 2. NIC OFFLOAD CONTEXT ==="

        $lso = Get-NetAdapterLso -Name $nic

        $lso |
            Format-Table Name,IPv4Enabled,IPv6Enabled,
                MaximumLsoVersionSupported,V1IPv4Enabled

        $mtu = (
            Get-NetIPInterface `
                -InterfaceAlias $nic `
                -AddressFamily IPv4
        ).NlMtu

        Write-Host "IPV4_MTU=$mtu"

        if (-not $lso.IPv4Enabled -or
            $lso.MaximumLsoVersionSupported -lt 2 -or
            $mtu -ne 1500) {
            throw "Offload context differs from recorded experiment"
        }

        Write-Host "LSOV2_CONTEXT_VERIFIED=YES"

        function Read-U16BE {
            param([byte[]]$Data,[int]$Index)

            return (
                ([int]$Data[$Index] * 256) +
                [int]$Data[($Index + 1)]
            )
        }

        function Read-IP {
            param(
                [byte[]]$Data,
                [int]$Index,
                [int]$Length
            )

            $address = [System.Net.IPAddress]::new(
                [byte[]]$Data[
                    $Index..($Index + $Length - 1)
                ]
            )

            return $address.ToString()
        }

        function Read-PCAPNG {

            param([hashtable]$Capture)

            Write-Host ""
            Write-Host "=== VERIFY $($Capture.Name) ==="

            $item = Get-Item -LiteralPath $Capture.Path

            $hash = (
                Get-FileHash `
                    -LiteralPath $Capture.Path `
                    -Algorithm SHA256
            ).Hash

            if ($item.Length -ne $Capture.Size -or
                $hash -ne $Capture.Hash) {
                throw "Evidence integrity mismatch"
            }

            Write-Host "SHA256=$hash"
            Write-Host "EVIDENCE_INTEGRITY=PASS"

            if ($item.Length -gt 32MB) { throw "Capture exceeds 32 MiB portable memory limit" }

            $b = [System.IO.File]::ReadAllBytes(
                $Capture.Path
            )

            if (-not [BitConverter]::IsLittleEndian) {
                throw "Unsupported host byte order"
            }

            $records = New-Object `
                'System.Collections.Generic.List[object]'

            $offset = 0
            $sections = 0
            $links = @()
            $total = 0
            $truncated = 0

            while ($offset -lt $b.Length) {

                if (($b.Length - $offset) -lt 12) {
                    throw "Incomplete PCAPNG block"
                }

                $start = $offset
                $type = [BitConverter]::ToUInt32($b,$start)
                $len = [BitConverter]::ToUInt32(
                    $b,($start + 4)
                )

                if ($len -lt 12 -or
                    ($len % 4) -ne 0 -or
                    $len -gt ($b.Length - $start)) {
                    throw "Invalid PCAPNG block length"
                }

                $offset = $start + [int]$len

                if ([BitConverter]::ToUInt32(
                    $b,($offset - 4)
                ) -ne $len) {
                    throw "PCAPNG block trailer mismatch"
                }

                if ($type -eq 0x0A0D0D0A) {

                    if ($len -lt 28 -or
                        [BitConverter]::ToUInt32(
                            $b,($start + 8)
                        ) -ne 0x1A2B3C4D) {
                        throw "Unsupported PCAPNG section"
                    }

                    $sections++
                    $links = @()
                    continue
                }

                if ($sections -eq 0) {
                    throw "Missing section header"
                }

                if ($type -eq 1) {

                    if ($len -lt 20) {
                        throw "Invalid interface block"
                    }

                    $links += [BitConverter]::ToUInt16(
                        $b,($start + 8)
                    )

                    continue
                }

                if ($type -in @(2,3)) {
                    throw "Unsupported packet block"
                }

                if ($type -ne 6) {
                    continue
                }

                if ($len -lt 32) {
                    throw "Invalid enhanced packet block"
                }

                $total++

                $ifid = [BitConverter]::ToUInt32(
                    $b,($start + 8)
                )

                $caplen = [BitConverter]::ToUInt32(
                    $b,($start + 20)
                )

                $origlen = [BitConverter]::ToUInt32(
                    $b,($start + 24)
                )

                $padded = [int](
                    4 * [math]::Ceiling($caplen / 4.0)
                )

                if ($ifid -ge $links.Count -or
                    $caplen -gt $origlen -or
                    $padded -gt ($len - 32)) {
                    throw "Invalid packet metadata"
                }

                if ($caplen -lt $origlen) {
                    $truncated++
                }

                $r = [pscustomobject]@{
                    Number = $total
                    Direction = 'UNKNOWN'
                    MACDirection = 'UNKNOWN'
                    EPBDirection = 'UNAVAILABLE'
                    DirectionConflict = $false
                    Family = 'UNKNOWN'
                    SourceIP = ''
                    DestinationIP = ''
                    Protocol = ''
                    SourcePort = $null
                    DestinationPort = $null
                    IcmpType = $null
                    Class = 'UNPARSED'
                    DecodeStatus = 'OK'
                    LSOV2Candidate = $false
                    CapturedLength = $caplen
                    OriginalLength = $origlen
                }

                $records.Add($r)

                $opt = $start + 28 + $padded
                $optEnd = $offset - 4
                $flagsSeen = $false

                while (($opt + 4) -le $optEnd) {

                    $optCode = [BitConverter]::ToUInt16(
                        $b,$opt
                    )

                    $optLen = [BitConverter]::ToUInt16(
                        $b,($opt + 2)
                    )

                    $optData = $opt + 4

                    $optPadded = [int](
                        4 * [math]::Ceiling($optLen / 4.0)
                    )

                    if (($optData + $optPadded) -gt $optEnd) {
                        throw "Invalid EPB option length"
                    }

                    if ($optCode -eq 0) {

                        if ($optLen -ne 0) {
                            throw "Invalid end-of-options"
                        }

                        break
                    }

                    if ($optCode -eq 2) {

                        if ($optLen -ne 4 -or $flagsSeen) {
                            throw "Invalid EPB flags option"
                        }

                        $flagsSeen = $true

                        $epbFlags = [BitConverter]::ToUInt32(
                            $b,$optData
                        )

                        switch ($epbFlags -band 3) {
                            0 { $r.EPBDirection = 'UNAVAILABLE' }
                            1 { $r.EPBDirection = 'RX' }
                            2 { $r.EPBDirection = 'TX' }
                            3 { $r.EPBDirection = 'RESERVED' }
                        }
                    }

                    $opt = $optData + $optPadded
                }

                if ($links[$ifid] -ne 1 -or
                    $caplen -lt 14) {

                    $r.DecodeStatus = 'UNSUPPORTED-LINK'
                    continue
                }

                $frame = $start + 28
                $end = $frame + [int]$caplen

                $dstMAC = [BitConverter]::ToString(
                    $b,$frame,6
                )

                $srcMAC = [BitConverter]::ToString(
                    $b,($frame + 6),6
                )

                if ($srcMAC -eq $localMAC) {
                    $r.MACDirection = 'TX'
                }
                elseif ($dstMAC -eq $localMAC) {
                    $r.MACDirection = 'RX'
                }
                else {
                    $r.MACDirection = 'OTHER'
                }

                $r.Direction = $r.MACDirection

                if ($r.EPBDirection -in @('TX','RX')) {

                    if ($r.MACDirection -in @('TX','RX') -and
                        $r.MACDirection -ne $r.EPBDirection) {

                        $r.DirectionConflict = $true
                        $r.Direction = 'CONFLICT'
                    }
                    else {
                        $r.Direction = $r.EPBDirection
                    }
                }

                $ether = Read-U16BE $b ($frame + 12)
                $ip = $frame + 14

                while ($ether -in @(0x8100,0x88A8,0x9100)) {

                    if (($ip + 4) -gt $end) {
                        throw "Incomplete VLAN header"
                    }

                    $ether = Read-U16BE $b ($ip + 2)
                    $ip += 4
                }

                if ($ether -eq 0x0806) {
                    $r.Family = 'ARP'
                    $r.Class = 'ARP'
                    continue
                }

                $fragmented = $false
                $transport = 0
                $proto = 0
                $limit = $end

                if ($ether -eq 0x0800) {

                    $r.Family = 'IPv4'

                    if (($ip + 20) -gt $end) {
                        $r.DecodeStatus = 'SHORT-IPV4'
                        continue
                    }

                    $version = [int]$b[$ip] -shr 4
                    $ihl = ([int]$b[$ip] -band 15) * 4
                    $iplen = Read-U16BE $b ($ip + 2)

                    if ($version -ne 4 -or
                        $ihl -lt 20 -or
                        ($ip + $ihl) -gt $end) {

                        $r.DecodeStatus = 'INVALID-IPV4'
                        continue
                    }

                    $r.SourceIP = Read-IP $b ($ip + 12) 4
                    $r.DestinationIP = Read-IP $b ($ip + 16) 4

                    $proto = [int]$b[($ip + 9)]
                    $transport = $ip + $ihl
                    $frag = Read-U16BE $b ($ip + 6)

                    if ($iplen -eq 0) {

                        $validLSO = $false

                        if ($r.MACDirection -eq 'TX' -and
                            $r.SourceIP -eq $localIP -and
                            $proto -eq 6 -and
                            ($frag -band 0x3FFF) -eq 0 -and
                            ($transport + 20) -le $end -and
                            $origlen -gt (
                                ($ip - $frame) + $mtu
                            )) {

                            $thl = (
                                [int]$b[($transport + 12)] -shr 4
                            ) * 4

                            $tcpFlags = [int]$b[
                                ($transport + 13)
                            ]

                            $validLSO = (
                                $thl -ge 20 -and
                                ($transport + $thl) -le $end -and
                                ($tcpFlags -band 0x26) -eq 0 -and
                                $origlen -gt (
                                    ($ip - $frame) + $ihl + $thl
                                )
                            )
                        }

                        if (-not $validLSO) {
                            $r.DecodeStatus = 'ZERO-IPLEN-REVIEW'
                            continue
                        }

                        $r.LSOV2Candidate = $true
                        $limit = $end
                    }
                    else {

                        if ($iplen -lt $ihl) {
                            $r.DecodeStatus = 'INVALID-IP-LENGTH'
                            continue
                        }

                        $limit = [math]::Min(
                            $end,($ip + $iplen)
                        )
                    }

                    if (($frag -band 0x1FFF) -ne 0) {
                        $fragmented = $true
                    }
                }
                elseif ($ether -eq 0x86DD) {

                    $r.Family = 'IPv6'

                    if (($ip + 40) -gt $end -or
                        ([int]$b[$ip] -shr 4) -ne 6) {

                        $r.DecodeStatus = 'INVALID-IPV6'
                        continue
                    }

                    $r.SourceIP = Read-IP $b ($ip + 8) 16
                    $r.DestinationIP = Read-IP $b ($ip + 24) 16

                    $payloadLength = Read-U16BE $b ($ip + 4)
                    $proto = [int]$b[($ip + 6)]
                    $transport = $ip + 40

                    if ($payloadLength -eq 0 -and
                        $proto -ne 59) {

                        $r.DecodeStatus = 'IPV6-ZERO-PAYLOAD-REVIEW'
                        continue
                    }

                    $limit = [math]::Min(
                        $end,
                        ($ip + 40 + $payloadLength)
                    )

                    $extensions = 0

                    while ($proto -in @(0,43,44,51,60)) {

                        $extensions++

                        if ($extensions -gt 16 -or
                            ($transport + 2) -gt $limit) {

                            $r.DecodeStatus = 'IPV6-EXTENSION-REVIEW'
                            break
                        }

                        $next = [int]$b[$transport]

                        if ($proto -eq 44) {

                            $extlen = 8

                            if (($transport + 8) -gt $limit) {
                                $r.DecodeStatus = 'SHORT-IPV6-FRAGMENT'
                                break
                            }

                            $frag = Read-U16BE `
                                $b ($transport + 2)

                            if (($frag -band 0xFFF8) -ne 0) {
                                $fragmented = $true
                            }
                        }
                        elseif ($proto -eq 51) {

                            $extlen = (
                                [int]$b[($transport + 1)] + 2
                            ) * 4
                        }
                        else {

                            $extlen = (
                                [int]$b[($transport + 1)] + 1
                            ) * 8
                        }

                        if (($transport + $extlen) -gt $limit) {
                            $r.DecodeStatus = 'IPV6-EXTENSION-TRUNCATED'
                            break
                        }

                        $transport += $extlen
                        $proto = $next

                        if ($fragmented) {
                            break
                        }
                    }
                }
                else {
                    $r.Family = 'OTHER'
                    $r.Class = 'OTHER-ETHERTYPE'
                    $r.Protocol = '0x{0:X4}' -f $ether
                    continue
                }

                $r.Protocol = "IP-$proto"

                if ($fragmented) {

                    $r.DecodeStatus = 'NONINITIAL-FRAGMENT'
                }
                elseif ($r.DecodeStatus -eq 'OK') {

                    switch ($proto) {
                        6  { $r.Protocol = 'TCP' }
                        17 { $r.Protocol = 'UDP' }
                        1  { $r.Protocol = 'ICMP' }
                        58 { $r.Protocol = 'ICMPv6' }
                    }

                    if ($proto -in @(6,17)) {

                        if (($transport + 4) -le $limit) {

                            $r.SourcePort = Read-U16BE `
                                $b $transport

                            $r.DestinationPort = Read-U16BE `
                                $b ($transport + 2)
                        }
                        else {
                            $r.DecodeStatus = 'SHORT-TRANSPORT'
                        }
                    }
                    elseif ($proto -in @(1,58)) {

                        if ($transport -lt $limit) {
                            $r.IcmpType = [int]$b[$transport]
                        }
                        else {
                            $r.DecodeStatus = 'SHORT-ICMP'
                        }
                    }
                }

                if ($r.DecodeStatus -ne 'OK') {
                    continue
                }

                if ($r.DirectionConflict) {
                    $r.Class = 'DIRECTION-CONFLICT'
                    continue
                }

                if ($r.Direction -ne 'TX') {
                    $r.Class = 'NON-TX'
                    continue
                }

                $dst = $r.DestinationIP
                $port = $r.DestinationPort

                $isDNS = (
                    $r.Protocol -in @('TCP','UDP') -and
                    $port -eq 53
                )

                if ($r.Family -eq 'IPv4') {

                    if ($dst -eq $vpnIP -and
                        $r.Protocol -eq 'TCP' -and
                        $port -eq 443 -and
                        $r.SourceIP -eq $localIP) {

                        if ($r.LSOV2Candidate) {
                            $r.Class = 'VPN-ENDPOINT-LSOV2'
                        }
                        else {
                            $r.Class = 'VPN-ENDPOINT-TCP443'
                        }
                    }
                    elseif ($dst -like "$lanPrefix*") {

                        if ($isDNS) {
                            $r.Class = 'LAN-DNS'
                        }
                        else {
                            $r.Class = 'LAN-IPV4'
                        }
                    }
                    elseif ($dst -eq '255.255.255.255' -and
                        $r.Protocol -eq 'UDP' -and
                        $r.SourcePort -eq 68 -and
                        $port -eq 67) {

                        $r.Class = 'DHCP-BROADCAST'
                    }
                    elseif ($isDNS) {

                        $r.Class = 'NONLAN-DNS53'
                    }
                    elseif ($dst -eq '255.255.255.255' -or
                        $dst -like '169.254.*' -or
                        [int]($dst.Split('.')[0]) -ge 224) {

                        $r.Class = 'IPV4-SPECIAL-REVIEW'
                    }
                    elseif ($r.Protocol -eq 'TCP' -and
                        $port -eq 853) {

                        $r.Class = 'NONLAN-TCP853'
                    }
                    elseif ($r.Protocol -eq 'TCP' -and
                        $port -eq 443) {

                        $r.Class = 'NONLAN-TCP443'
                    }
                    elseif ($r.Protocol -eq 'UDP' -and
                        $port -eq 443) {

                        $r.Class = 'NONLAN-UDP443'
                    }
                    else {
                        $r.Class = 'NONLAN-OTHER-IPV4'
                    }
                }
                else {

                    $address = [System.Net.IPAddress]::Parse($dst)
                    $ab = $address.GetAddressBytes()

                    $localMulticast = (
                        $ab[0] -eq 255 -and
                        ($ab[1] -band 15) -in @(1,2)
                    )

                    if ($address.IsIPv6LinkLocal -or
                        $localMulticast) {

                        if ($isDNS) {
                            $r.Class = 'IPV6-LINKLOCAL-DNS'
                        }
                        else {
                            $r.Class = 'IPV6-LINKLOCAL'
                        }
                    }
                    elseif ($isDNS) {
                        $r.Class = 'IPV6-NONLOCAL-DNS'
                    }
                    else {
                        $r.Class = 'IPV6-NONLOCAL-REVIEW'
                    }
                }
            }

            if ($total -ne $Capture.Count -or
                $records.Count -ne $total) {
                throw "Packet inventory mismatch"
            }

            Write-Host "PACKETS_PARSED=$total"
            Write-Host "PACKETS_TRUNCATED=$truncated"
            Write-Host "PCAPNG_SECTIONS=$sections"

            return [pscustomobject]@{
                Name = $Capture.Name
                Records = $records
                Count = $total
            }
        }

        Write-Host "=== 3. ANALYZE CAPTURES ==="

        $summaries = @()
        $regressionFailures = 0

        foreach ($capture in $captures) {

            $decoded = Read-PCAPNG -Capture $capture
            $rows = $decoded.Records

            Write-Host ""
            Write-Host "=== $($capture.Name): PACKET INVENTORY ==="

            $rows |
                Group-Object Family,MACDirection |
                Select-Object Name,Count |
                Format-Table -AutoSize

            Write-Host "=== EPB DIRECTION METADATA ==="

            $rows |
                Group-Object MACDirection,EPBDirection,Direction |
                Select-Object Name,Count |
                Format-Table -AutoSize

            $conflicts = @(
                $rows | Where-Object {
                    $_.DirectionConflict -or
                    $_.EPBDirection -eq 'RESERVED'
                }
            )

            $unknown = @(
                $rows | Where-Object {
                    $_.Direction -in @('UNKNOWN','CONFLICT') -or
                    (
                        $_.Direction -eq 'OTHER' -and
                        $_.SourceIP -eq $localIP
                    )
                }
            )

            $issues = @(
                $rows | Where-Object {
                    $_.DecodeStatus -ne 'OK'
                }
            )

            $tx = @(
                $rows | Where-Object {
                    $_.Direction -eq 'TX'
                }
            )

            $macTX = @(
                $rows | Where-Object {
                    $_.MACDirection -eq 'TX'
                }
            )

            Write-Host "MAC_TX_COUNT=$($macTX.Count)"
            Write-Host "EFFECTIVE_TX_COUNT=$($tx.Count)"
            Write-Host "DIRECTION_CONFLICTS=$($conflicts.Count)"
            Write-Host "UNRESOLVED_DIRECTION=$($unknown.Count)"
            Write-Host "DECODE_REVIEW_COUNT=$($issues.Count)"

            Write-Host "=== OUTBOUND TRAFFIC CLASSES ==="

            $tx |
                Group-Object Class |
                Sort-Object Count -Descending |
                Select-Object Name,Count |
                Format-Table -AutoSize

            Write-Host "=== ALL OUTBOUND IP DESTINATIONS ==="

            $tx |
                Where-Object {
                    $_.Family -in @('IPv4','IPv6')
                } |
                Group-Object SourceIP,DestinationIP,
                    Protocol,DestinationPort,Class |
                Sort-Object Count -Descending |
                ForEach-Object {

                    $first = $_.Group[0]

                    [pscustomobject]@{
                        SourceIP = $first.SourceIP
                        DestinationIP = $first.DestinationIP
                        Protocol = $first.Protocol
                        Port = $first.DestinationPort
                        Class = $first.Class
                        Records = $_.Count
                    }
                } |
                Format-Table -AutoSize -Wrap

            Write-Host "=== LSOV2 CANDIDATES ==="

            $lsoRows = @(
                $rows | Where-Object {
                    $_.LSOV2Candidate
                }
            )

            $lsoRows |
                Select-Object Number,Direction,SourceIP,
                    DestinationIP,DestinationPort,
                    CapturedLength,OriginalLength,Class |
                Format-Table -AutoSize -Wrap

            Write-Host "=== IPV6 INVENTORY ==="

            $rows |
                Where-Object {
                    $_.Family -eq 'IPv6'
                } |
                Select-Object Number,Direction,SourceIP,
                    DestinationIP,Protocol,
                    DestinationPort,Class,DecodeStatus |
                Format-Table -AutoSize -Wrap

            Write-Host "=== UNRESOLVED RECORDS ==="

            $rows |
                Where-Object {
                    $_.DecodeStatus -ne 'OK' -or
                    $_.DirectionConflict -or
                    $_.Direction -eq 'UNKNOWN' -or
                    $_.EPBDirection -eq 'RESERVED'
                } |
                Select-Object Number,Direction,Family,
                    SourceIP,DestinationIP,Protocol,
                    DestinationPort,DecodeStatus |
                Format-Table -AutoSize -Wrap

            if ($mode -eq 'Regression') {
                Write-Host "=== CONTROL FLOW REGRESSION ==="
    
                $tests = @(
                    @{Name='HTTPS-CF';IP='1.1.1.1';Proto='TCP';Port=443;ATX=36;ARX=50},
                    @{Name='DNS-CF-UDP';IP='1.1.1.1';Proto='UDP';Port=53;ATX=2;ARX=2},
                    @{Name='DNS-GOOGLE';IP='8.8.8.8';Proto='UDP';Port=53;ATX=2;ARX=2},
                    @{Name='DNS-CF-TCP';IP='1.1.1.1';Proto='TCP';Port=53;ATX=13;ARX=10}
                )
    
                $flowResults = @(
                    foreach ($test in $tests) {
    
                        $sent = @(
                            $rows | Where-Object {
                                $_.MACDirection -eq 'TX' -and
                                $_.SourceIP -eq $localIP -and
                                $_.DestinationIP -eq $test.IP -and
                                $_.Protocol -eq $test.Proto -and
                                $_.DestinationPort -eq $test.Port
                            }
                        ).Count
    
                        $received = @(
                            $rows | Where-Object {
                                $_.MACDirection -eq 'RX' -and
                                $_.DestinationIP -eq $localIP -and
                                $_.SourceIP -eq $test.IP -and
                                $_.Protocol -eq $test.Proto -and
                                $_.SourcePort -eq $test.Port
                            }
                        ).Count
    
                        if ($capture.Name -eq 'A-POSITIVE-CONTROL') {
                            $pass = (
                                $sent -eq $test.ATX -and
                                $received -eq $test.ARX
                            )
                        }
                        else {
                            $pass = ($sent -eq 0 -and $received -eq 0)
                        }
    
                        if (-not $pass) {
                            $regressionFailures++
                        }
    
                        [pscustomobject]@{
                            Test = $test.Name
                            TX = $sent
                            RX = $received
                            RegressionPass = $pass
                        }
                    }
                )
    
                $flowResults | Format-Table -AutoSize
            }

            $summary = [pscustomobject]@{
                Experiment = $capture.Name
                Total = $decoded.Count
                MAC_TX = $macTX.Count
                TX = $tx.Count

                LAN = @(
                    $tx | Where-Object {
                        $_.Class -eq 'LAN-IPV4'
                    }
                ).Count

                VPN_Normal = @(
                    $tx | Where-Object {
                        $_.Class -eq 'VPN-ENDPOINT-TCP443'
                    }
                ).Count

                VPN_LSO = @(
                    $tx | Where-Object {
                        $_.Class -eq 'VPN-ENDPOINT-LSOV2'
                    }
                ).Count

                LSO_Total = $lsoRows.Count

                WAN_IPv4 = @(
                    $tx | Where-Object {
                        $_.Class -like 'NONLAN-*'
                    }
                ).Count

                WAN_DNS53 = @(
                    $tx | Where-Object {
                        $_.Class -eq 'NONLAN-DNS53'
                    }
                ).Count

                LAN_DNS53 = @(
                    $tx | Where-Object {
                        $_.Class -eq 'LAN-DNS'
                    }
                ).Count

                IPv6_TX = @(
                    $tx | Where-Object {
                        $_.Family -eq 'IPv6'
                    }
                ).Count

                OtherDirection = @($rows | Where-Object { $_.Direction -eq 'OTHER' }).Count
                EPBUnavailable = @($rows | Where-Object { $_.EPBDirection -eq 'UNAVAILABLE' }).Count
                TXReview = @($tx | Where-Object {
                    $_.DecodeStatus -ne 'OK' -or
                    ($_.Class -notin @('LAN-IPV4','VPN-ENDPOINT-TCP443','VPN-ENDPOINT-LSOV2','DHCP-BROADCAST','ARP') -and $_.Class -notlike 'NONLAN-*')
                }).Count
                Review = $issues.Count
                DirectionConflicts = $conflicts.Count
                UnknownDirection = $unknown.Count
            }

            $summaries += $summary

            if ($mode -eq 'Regression') {
                $regressionPass = (
                    $summary.MAC_TX -eq $capture.ExpectedTX -and
                    $summary.LAN -eq $capture.ExpectedLAN -and
                    $summary.VPN_Normal -eq $capture.ExpectedVPN -and
                    $summary.VPN_LSO -eq $capture.ExpectedLSO -and
                    $summary.WAN_IPv4 -eq $capture.ExpectedWAN -and
                    $summary.WAN_DNS53 -eq $capture.ExpectedDNS -and
                    $summary.LAN_DNS53 -eq 0 -and
                    $summary.LSO_Total -eq $capture.ExpectedLSO -and
                    $summary.Review -eq 0 -and
                    $summary.DirectionConflicts -eq 0 -and
                    $summary.UnknownDirection -eq 0
                )
    
                Write-Host "CAPTURE_REGRESSION_PASS=$regressionPass"
    
                if (-not $regressionPass) {
                    $regressionFailures++
                }
            }

        }

        Write-Host "=== 4. FINAL CAPTURE COMPARISON ==="

        $summaries |
            Format-Table Experiment,Total,MAC_TX,TX,
                LAN,VPN_Normal,VPN_LSO,
                WAN_IPv4,WAN_DNS53,LAN_DNS53 -AutoSize

        $summaries |
            Format-Table Experiment,LSO_Total,
                IPv6_TX,Review,DirectionConflicts,
                UnknownDirection -AutoSize

        $summaries | Format-Table Experiment,OtherDirection,EPBUnavailable,TXReview -AutoSize

        Write-Host "=== 5. FINAL RESULT ==="

        Write-Host "ANALYZER_VERSION=0.3"
        Write-Host "PORTABLE_REVISION=0.3-P1"
        if ($mode -eq 'Regression') { Write-Host "REGRESSION_FAILURES=$regressionFailures" }
        Write-Host "LSOV2_RECORDS_COUNTED_SEPARATELY=YES"
        Write-Host "RAW_PAYLOAD_PRINTED=NO"
        Write-Host "EVIDENCE_CHANGED=NO"
        Write-Host "NIC_CONFIGURATION_CHANGED=NO"
        Write-Host "FIREWALL_CHANGED=NO"
        Write-Host "ROLLBACK_TASK_CHANGED=NO"

        if ($mode -eq 'Regression') {
            if ($regressionFailures -ne 0) {
                throw "Analyzer regression requires investigation"
            }
            Write-Host "CAPTURE_A_REGRESSION=PASS"
            Write-Host "CAPTURE_B_REGRESSION=PASS"
            Write-Host "PCAPNG_ANALYZER_V03_PORTABLE_REGRESSION=PASS"
        }
        else {
            Write-Host "PCAPNG_ANALYSIS_COMPLETED=YES"
            Write-Host "SECURITY_CONCLUSION=MANUAL_REVIEW_REQUIRED"
        }
        Write-Host "WIRE_TRAFFIC_AND_COVERAGE_NOT_PROVEN=YES"
    }
    finally {
        Write-Host ""
        Write-Host "======== END: VPNLAB-WIN02-07-PCAPNG-ANALYZER-V03-PORTABLE ========" -ForegroundColor Green
    }
}
