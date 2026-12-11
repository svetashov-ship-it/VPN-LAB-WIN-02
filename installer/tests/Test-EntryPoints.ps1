# Windows PowerShell 5.1 x64, development/CI PC.
# Exercise actual entry points via child powershell.exe -File and a harmless fixture module.
[CmdletBinding()]
param()
Write-Host '******** START: VPNKS-INSTALL-08-ENTRYPOINT-SELFTEST ********' -ForegroundColor Red
$fixture=$null
try {
    $ErrorActionPreference='Stop'
    Write-Host ''
    $source=Split-Path -Parent $PSScriptRoot
    $fixture=Join-Path ([IO.Path]::GetTempPath()) ('VPNKS entrypoint '+[guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path $fixture
    foreach ($name in @('Install-KillSwitch.ps1','Test-KillSwitch.ps1')) {
        Copy-Item -LiteralPath (Join-Path $source $name) -Destination $fixture
    }
    # This fixture deliberately provides no mutating functions or trial module.
    $mock=@'
function Assert-KsWindows {}
function Get-KsInventory { [pscustomobject]@{ Fixture='DISCOVERY' } }
function Read-KsSettings {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Fixture config missing: $Path" }
    $v=Get-Content -LiteralPath $Path -Raw
    if ($v -notin @('DEFAULT_FIXTURE','EXPLICIT_FIXTURE')) { throw 'Unexpected fixture content' }
    Write-Host "FIXTURE_SETTINGS=$v"
    [pscustomobject]@{ Fixture=$v }
}
function Assert-KsHostConfig {
    param($Settings,[string]$Expected)
    [pscustomobject]@{ Fixture=$Expected }
}
function Assert-KsCleanBaseline {}
function Get-KsRulePlan {
    param($Settings)
    [pscustomobject]@{ Name='FIXTURE' }
}
function Assert-KsPolicy {
    param($Settings)
    Get-KsRulePlan $Settings
}
Export-ModuleMember -Function *
'@
    [IO.File]::WriteAllText((Join-Path $fixture 'KillSwitch.ReadOnly.psm1'),$mock)
    $explicit=Join-Path $fixture 'explicit settings.json'
    [IO.File]::WriteAllText($explicit,'EXPLICIT_FIXTURE')
    $ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    function Test-Entry([string]$Name,[string[]]$Arguments,[string[]]$Markers) {
        $script=Join-Path $fixture $Name
        $result=@(& $ps -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $script @Arguments)
        $rc=$LASTEXITCODE
        $result | Out-Host
        if ($rc -ne 0) { throw "Child entry point failed: $Name ($rc)" }
        $joined=$result -join "\n"
        foreach ($marker in $Markers) {
            if (-not $joined.Contains($marker)) { throw "Missing child output: $marker" }
        }
        Write-Host "CHILD_ENTRYPOINT=PASS FILE=$Name"
    }
    Push-Location -LiteralPath $env:SystemRoot
    try {
        # Discover must work even when settings.local.json does not exist.
        Test-Entry 'Install-KillSwitch.ps1' @('-Mode','Discover') @('DISCOVERY_COMPLETED=YES','FIREWALL_CHANGED=NO','TASKS_CHANGED=NO')
        [IO.File]::WriteAllText((Join-Path $fixture 'settings.local.json'),'DEFAULT_FIXTURE')
        Test-Entry 'Install-KillSwitch.ps1' @('-Mode','Plan') @('FIXTURE_SETTINGS=DEFAULT_FIXTURE','READONLY_PLAN_COMPATIBILITY=PASS')
        Test-Entry 'Install-KillSwitch.ps1' @('-Mode','Plan','-SettingsPath',$explicit) @('FIXTURE_SETTINGS=EXPLICIT_FIXTURE','READONLY_PLAN_COMPATIBILITY=PASS')
        Test-Entry 'Test-KillSwitch.ps1' @('-Mode','Policy') @('FIXTURE_SETTINGS=DEFAULT_FIXTURE','SCOPED_POLICY_COMPARISON=PASS')
        Test-Entry 'Test-KillSwitch.ps1' @('-Mode','Policy','-SettingsPath',$explicit) @('FIXTURE_SETTINGS=EXPLICIT_FIXTURE','SCOPED_POLICY_COMPARISON=PASS')
    }
    finally { Pop-Location }
    Write-Host 'ENTRYPOINT_SELFTEST=PASS'
    Write-Host 'LIVE_NETSECURITY=NOT_TESTED'
}
finally {
    try {
        if ($null -ne $fixture -and (Test-Path -LiteralPath $fixture)) {
            Remove-Item -LiteralPath $fixture -Recurse -Force
        }
    }
    finally {
        Write-Host ''
        Write-Host '======== END: VPNKS-INSTALL-08-ENTRYPOINT-SELFTEST ========' -ForegroundColor Green
    }
}
