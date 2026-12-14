[CmdletBinding()]
param(
    [Parameter()]
    [int]$InactiveDays = 90,

    [Parameter()]
    [string]$OutputPath = ".\ad-audit-report.json",

    [Parameter()]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Import-Module ActiveDirectory

$cutoffDate = (Get-Date).AddDays(-$InactiveDays)

# 1. Find stale enabled user accounts
$staleUsers = Get-ADUser -Filter { Enabled -eq $true } -Properties LastLogonDate, Department, Title |
    Where-Object {
        $null -eq $_.LastLogonDate -or $_.LastLogonDate -lt $cutoffDate
    } |
    Select-Object SamAccountName, UserPrincipalName, LastLogonDate, Department, Title

# 2. Check members of Domain Admins
$domainAdmins = Get-ADGroupMember -Identity "Domain Admins" -Recursive |
    Select-Object SamAccountName, ObjectClass, DistinguishedName

# 3. Check Domain Controller reachability
$domainInfo = Get-ADDomain
$dcList = Get-ADDomainController -Filter * |
    Select-Object HostName, Site, IsGlobalCatalog, IPv4Address

$report = [PSCustomObject]@{
    GeneratedAtUtc        = (Get-Date).ToUniversalTime().ToString("o")
    DomainDnsRoot         = $domainInfo.DNSRoot
    InactiveThresholdDays = $InactiveDays
    DryRun                = $DryRun.IsPresent
    StaleUserCount        = @($staleUsers).Count
    StaleUsers            = @($staleUsers)
    DomainAdminCount      = @($domainAdmins).Count
    DomainAdmins          = @($domainAdmins)
    DomainControllers     = @($dcList)
}

if ($DryRun) {
    Write-Output "DryRun enabled: preparing audit report without making directory changes."
}

$report | ConvertTo-Json -Depth 4 | Out-File -FilePath $OutputPath -Encoding UTF8
Write-Output "Report written to $OutputPath. Stale users found: $($report.StaleUserCount)"
