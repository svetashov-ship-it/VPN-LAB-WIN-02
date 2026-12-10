# Windows PowerShell 5.1 x64; developer/CI Windows host; no elevation, GPO or task changes.
[CmdletBinding()]
param()
Write-Host '******** START: VPNKS-INSTALL-07-RECOVERY-SELFTEST ********' -ForegroundColor Red
try {
    $ErrorActionPreference='Stop'
    Write-Host ''
    $dir=Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $dir 'KillSwitch.ReadOnly.psm1') -Force
    Import-Module (Join-Path $dir 'KillSwitch.Trial.psm1') -Force
    $s=[pscustomobject]@{
        EthernetAlias='Ethernet-test';TunAlias='happ-xray';LanCidr='192.0.2.0/24'
        DhcpServer='192.0.2.1';VpnEndpoint='198.51.100.10'
        XrayPath='C:\Test\Happ\core\xray.exe'
    }
    $names=@((Get-KsRulePlan $s).Name)
    $fixture="C:\ProgramData\VPNKS-Portable-0123456789abcdef0123456789abcdef"
    function Assert-True([bool]$Condition,[string]$Label) {
        if (-not $Condition) { throw "Assertion failed: $Label" }
        Write-Host "PASS $Label"
    }
    foreach ($probe in @($true,$false)) {
        $code=Get-KsRollbackCode $fixture 'TEST-PC' $names -ProbeOnly:$probe
        $code2=Get-KsRollbackCode $fixture 'TEST-PC' $names -ProbeOnly:$probe
        Assert-True ($code -ceq $code2) "stable worker generation probe=$probe"
        $match=[regex]::Match($code,"FromBase64String\('([A-Za-z0-9+/=]+)'\)")
        Assert-True $match.Success 'embedded data found'
        $d=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($match.Groups[1].Value)) | ConvertFrom-Json
        Assert-True ($d.HostName -eq 'TEST-PC' -and $d.Directory -eq $fixture -and $d.ProbeOnly -eq $probe) 'embedded context'
        Assert-KsSet 'embedded nine exact names' $names @($d.Names)
        $tokens=$null; $errors=$null
        $ast=[System.Management.Automation.Language.Parser]::ParseInput($code,[ref]$tokens,[ref]$errors)
        Assert-True (@($errors).Count -eq 0) 'generated SYSTEM worker AST'
        $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
        Assert-True (([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded))) -ceq $code) 'UTF16LE task argument round-trip'
        $commandLength=$encoded.Length+512
        Assert-True ($commandLength -lt 32767) 'conservative Windows command length bound'
        # Worker is parsed, never invoked. No external script or WFW import.
        Assert-True ($code -notmatch '(?im)^\s*(Import-Module|Invoke-Expression|netsh(?:\.exe)?)\b') 'self-contained worker'
        Assert-True ($code -match 'Remove-NetFirewallRule -PolicyStore localhost -Name \$rule.Name') 'exact-name deletion'
        Assert-True ($code -match 'IDENTITY=S-1-5-18' -and $code -match 'ROLLBACK_RESULT=PASS') 'result contract'
    }
    $wrong=@($names)
    $wrong[0]='UnrelatedRule'
    $rejected=$false
    try { Get-KsRollbackCode $fixture 'TEST-PC' $wrong | Out-Null }
    catch { $rejected=$true }
    Assert-True $rejected 'foreign rule inventory rejected'
    Write-Host 'RECOVERY_PLAN_SELFTEST=PASS'
    Write-Host 'SYSTEM_TASK_EXECUTION=NOT_PERFORMED'
    Write-Host 'LIVE_POLICY_MUTATION=NOT_PERFORMED'
}
finally {
    Write-Host ''
    Write-Host '======== END: VPNKS-INSTALL-07-RECOVERY-SELFTEST ========' -ForegroundColor Green
}
