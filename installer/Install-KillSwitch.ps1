# Windows PowerShell 5.1 x64, elevated, target second PC.
# Candidate 0.1: discovery/plan only. No installation action exists yet.
[CmdletBinding()]
param(
    [ValidateSet('Discover','Plan')][string]$Mode='Discover',
    [string]$SettingsPath=(Join-Path $PSScriptRoot 'settings.local.json')
)
Write-Host '******** START: VPNKS-INSTALL-01-DISCOVER-PLAN ********' -ForegroundColor Red
try {
    $ErrorActionPreference='Stop'
    Write-Host ''
    Import-Module (Join-Path $PSScriptRoot 'KillSwitch.ReadOnly.psm1') -Force -ErrorAction Stop
    Assert-KsWindows
    Write-Host '=== READ-ONLY INVENTORY (LOCAL SENSITIVE DATA) ==='
    Get-KsInventory | ConvertTo-Json -Depth 7
    if ($Mode -eq 'Plan') {
        $s=Read-KsSettings $SettingsPath
        Assert-KsHostConfig $s -Expected ON | Format-List
        Assert-KsCleanBaseline
        Write-Host '=== PROPOSED V1.4A-R2 RULES (NOT APPLIED) ==='
        @(Get-KsRulePlan $s) | ConvertTo-Json -Depth 6
        Write-Host 'PROPOSED_PROFILES=Domain,Private,Public;Outbound=Block;LocalMerge=False;LogBlocked=True'
        Write-Host 'READONLY_PLAN_COMPATIBILITY=PASS'
        Write-Host 'VPN_EGRESS_VERIFIED=NO'
    }
    else { Write-Host 'DISCOVERY_COMPLETED=YES' }
    Write-Host 'INSTALLATION_IMPLEMENTED=NO'
    Write-Host 'FIREWALL_CHANGED=NO'
    Write-Host 'TASKS_CHANGED=NO'
}
finally {
    Write-Host ''
    Write-Host '======== END: VPNKS-INSTALL-01-DISCOVER-PLAN ========' -ForegroundColor Green
}
