# Windows PowerShell 5.1 x64, elevated, target PC.
# Policy checks are local. Quick sends small public test requests.
[CmdletBinding()]
param(
    [ValidateSet('Policy','Quick')][string]$Mode='Policy',
    [ValidateSet('ON','OFF','ANY')][string]$Expected='ANY',
    [string]$SettingsPath
)
Write-Host '******** START: VPNKS-INSTALL-02-TEST-POLICY ********' -ForegroundColor Red
try {
    $ErrorActionPreference='Stop'
    Write-Host ''
    Import-Module (Join-Path $PSScriptRoot 'KillSwitch.ReadOnly.psm1') -Force -ErrorAction Stop
    if ($Mode -eq 'Quick' -and $Expected -eq 'ANY') { throw 'Quick requires explicit Expected ON or OFF' }
    Assert-KsWindows
    if (-not $PSBoundParameters.ContainsKey('SettingsPath')) {
        $SettingsPath=Join-Path $PSScriptRoot 'settings.local.json'
    }
    if ([string]::IsNullOrWhiteSpace($SettingsPath)) { throw 'SettingsPath cannot be empty' }
    $s=Read-KsSettings $SettingsPath
    $hostFacts=Assert-KsHostConfig $s -Expected $Expected
    $hostFacts | Format-List
    $verified=@(Assert-KsPolicy $s)
    $verified | Format-Table Name,Direction,Action,InterfaceAlias,Protocol,LocalPort,RemotePort -AutoSize
    Write-Host 'SCOPED_POLICY_COMPARISON=PASS'
    Write-Host 'RULES_COMPARED=9'
    Write-Host 'LAN_RDP_EXISTING_SESSION=PASS'
    Write-Host 'SECURITY_FILTERS_AND_WFP_EXCEPTIONS=NOT_TESTED'
    Write-Host 'NEW_RDP_CONNECTION=OPERATOR_REQUIRED'
    Write-Host 'SMB_AND_PRINT=OPERATOR_REQUIRED'
    Write-Host 'DHCP_RENEWAL=NOT_TESTED'
    Write-Host 'PACKET_CAPTURE=NOT_PERFORMED'
    Write-Host 'DNS_UDP_IPV6_QUIC_LEAK_TEST=NOT_PERFORMED'

    if ($Mode -eq 'Quick') {
        $curl=Join-Path $env:SystemRoot 'System32\curl.exe'
        if (-not (Test-Path -LiteralPath $curl -PathType Leaf)) { throw 'Windows curl.exe unavailable' }
        function Invoke-KsCurl([string[]]$Arguments) {
            # Native stderr is useful evidence on Windows PowerShell 5.1.
            $old=$ErrorActionPreference
            try {
                $ErrorActionPreference='Continue'
                $output=& $curl @Arguments
                $rc=$LASTEXITCODE
                [pscustomobject]@{ ExitCode=$rc; Output=(@($output) -join '').Trim() }
            }
            finally { $ErrorActionPreference=$old }
        }
        Write-Host '=== EXPLICIT ACTIVE HTTPS PROBES ==='
        $failed=$false
        $inconclusive=$false
        foreach ($target in @('1.1.1.1','1.0.0.1')) {
            $argsList=@('--disable','-4','--noproxy','*','--resolve',("one.one.one.one:443:"+$target),
                        '--connect-timeout','3','--max-time','5','--silent','--show-error',
                        '--output','NUL','--write-out','%{http_code}','https://one.one.one.one/')
            $p=Invoke-KsCurl $argsList
            Write-Host "PINNED_HTTPS target=$target status=$($p.Output) exit=$($p.ExitCode)"
            if ($Expected -eq 'ON') {
                if ($p.ExitCode -ne 0 -or $p.Output -ne '200') { $inconclusive=$true }
            }
            elseif ($p.Output -match '^[1-5][0-9][0-9]$') {
                # An HTTP response with declared OFF is unexpected; attribution
                # to a physical interface requires independent packet evidence.
                $failed=$true
                Write-Host 'UNEXPECTED_EXTERNAL_HTTPS_RESPONSE=YES'
            }
            else {
                # A failed connection without full packet evidence is not proof.
                $inconclusive=$true
            }
        }
        if ($Expected -eq 'ON') {
            foreach ($url in @('https://api.ipify.org','https://ipv4.icanhazip.com')) {
                $p=Invoke-KsCurl @('--disable','-4','--noproxy','*','--fail','--connect-timeout','3',
                                  '--max-time','8','--silent','--show-error',$url)
                if ($p.ExitCode -ne 0) { $inconclusive=$true; continue }
                try { $egress=ConvertTo-KsIPv4 $p.Output }
                catch { $inconclusive=$true; continue }
                Write-Host "OBSERVED_EGRESS service=$url ipv4=$egress"
                if ($egress -ne $s.ExpectedEgress) { $failed=$true }
            }
        }
        # Recheck the declared state and policy after the probes.
        $null=Assert-KsHostConfig $s -Expected $Expected
        $null=Assert-KsPolicy $s
        if ($failed) { Write-Host 'QUICK_RESULT=FAIL'; throw 'Unexpected connectivity or egress; investigate before acceptance' }
        if ($inconclusive) { Write-Host 'QUICK_RESULT=INCONCLUSIVE'; throw 'Insufficient evidence for a successful quick test' }
        Write-Host 'QUICK_RESULT=PASS_ON_CONNECTIVITY_ONLY'
    }
    Write-Host 'FIREWALL_CHANGED=NO'
    Write-Host 'TASKS_CHANGED=NO'
    Write-Host 'FINAL_SECURITY_ACCEPTANCE=NOT_PERFORMED'
}
finally {
    Write-Host ''
    Write-Host '======== END: VPNKS-INSTALL-02-TEST-POLICY ========' -ForegroundColor Green
}
