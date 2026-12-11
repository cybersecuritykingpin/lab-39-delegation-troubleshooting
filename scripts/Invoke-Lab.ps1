#Requires -Version 5.1
#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Lab 39: AD delegation troubleshooting. Breaks, resets, and verifies help-desk password resets.

.EXAMPLE
    C:\Lab\Invoke-Lab.ps1 -Action Break -Scenario 1
    C:\Lab\Invoke-Lab.ps1 -Action Verify
    C:\Lab\Invoke-Lab.ps1 -Action Reset
#>

param(
    [Parameter(Mandatory)]
    [ValidateSet('Reset', 'Break', 'Verify')]
    [string]$Action,

    [ValidateRange(1, 3)]
    [int]$Scenario
)

$ErrorActionPreference = 'Stop'
$expectedDomain = 'corp.example.test'
$computer = Get-CimInstance -ClassName Win32_ComputerSystem
if ($computer.Name -ne 'DC01' -or $computer.Domain -ne $expectedDomain -or $computer.DomainRole -ne 5) {
    throw 'Run this script on DC01, the lab domain controller.'
}
if ($Action -eq 'Break' -and -not $Scenario) {
    throw 'Choose a scenario: -Scenario 1 through 3.'
}

Import-Module ActiveDirectory
$domain = Get-ADDomain -Identity $expectedDomain
$domainDn = $domain.DistinguishedName
$root = "OU=Corp,$domainDn"
$users = "OU=Users,$root"
$sales = "OU=Sales,$users"
$engineering = "OU=Engineering,$users"
$itStaff = "OU=IT,$users"
$stateFile = 'C:\Lab\state.json'

$helpDeskGroup = 'Help Desk'
$technician = 'hd.sam'
$salesRep = 's.lee'
$salesManager = 'm.chen'
$engineer = 'e.ruiz'
$resetPassword = [guid]'00299570-246d-11d0-a768-00aa006e0529'
$userClass = [guid]'bf967aba-0de6-11d0-a285-00aa003049e2'

$tickets = @{
    1 = @'
TICKET 1 - Help desk can't reset Sales passwords
From: Help desk lead
IT delegated password resets for Sales staff to the Help Desk group last week. Sam (hd.sam)
gets "Access is denied" when he resets s.lee's password. Fix it so Help Desk can reset
passwords for Sales users, and only Sales users.
'@
    2 = @'
TICKET 2 - Delegation is there, but Sam is still denied
From: Help desk lead
We checked: Help Desk has Reset Password on the Sales OU. Sam still can't reset s.lee or
m.chen. Someone did a "permissions cleanup" on Sales last month. Find out what's blocking
him, and fix it.
'@
    3 = @'
TICKET 3 - Help desk can reset everyone in Sales except the manager
From: Help desk lead
Sam can reset s.lee. He can't reset m.chen, the Sales manager. m.chen was given extra
rights during a migration last year, and nobody remembers removing them. Even after IT
re-added Help Desk's permission on m.chen's account, it disappeared within the hour.
m.chen is a normal Sales user now. Fix it so Help Desk can reset m.chen too.
'@
}

function Write-Pass([string]$Message) { Write-Host "PASS  $Message" -ForegroundColor Green }
function Write-Fail([string]$Message) { Write-Host "FAIL  $Message" -ForegroundColor Red }
function Write-Hint([string]$Message) { Write-Host "      $Message" -ForegroundColor Yellow }

function Initialize-OrganizationalUnit([string]$Name, [string]$Path) {
    $dn = "OU=$Name,$Path"
    if (-not (Get-ADOrganizationalUnit -LDAPFilter "(distinguishedName=$dn)" -SearchBase $Path -SearchScope OneLevel)) {
        New-ADOrganizationalUnit -Name $Name -Path $Path -ProtectedFromAccidentalDeletion $true
    }
}

function New-LabPassword {
    $bytes = [byte[]]::new(18)
    $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $generator.GetBytes($bytes) } finally { $generator.Dispose() }
    ConvertTo-SecureString ('Lab39!' + [Convert]::ToBase64String($bytes)) -AsPlainText -Force
}

function Initialize-User([string]$Sam, [string]$Name, [string]$Path) {
    $user = Get-ADUser -LDAPFilter "(sAMAccountName=$Sam)"
    if (-not $user) {
        New-ADUser -Name $Name -SamAccountName $Sam -UserPrincipalName "$Sam@$expectedDomain" -Path $Path `
            -AccountPassword (New-LabPassword) -Enabled $true
    } elseif ($user.DistinguishedName -ne "CN=$Name,$Path") {
        Move-ADObject -Identity $user.DistinguishedName -TargetPath $Path
    }
}

function New-ResetRule([System.Security.AccessControl.AccessControlType]$Type) {
    $group = Get-ADGroup -Identity $helpDeskGroup
    [System.DirectoryServices.ActiveDirectoryAccessRule]::new(
        $group.SID,
        [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight,
        $Type,
        $resetPassword,
        [System.DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents,
        $userClass
    )
}

function Remove-HelpDeskRules([string]$DistinguishedName) {
    $group = Get-ADGroup -Identity $helpDeskGroup
    $path = "AD:\$DistinguishedName"
    $acl = Get-Acl -Path $path
    $rules = $acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference -eq $group.SID }
    if ($rules) {
        foreach ($rule in $rules) { [void]$acl.RemoveAccessRuleSpecific($rule) }
        Set-Acl -Path $path -AclObject $acl
    }
}

function Add-Rule([string]$DistinguishedName, [System.DirectoryServices.ActiveDirectoryAccessRule]$Rule) {
    $path = "AD:\$DistinguishedName"
    $acl = Get-Acl -Path $path
    $acl.AddAccessRule($Rule)
    Set-Acl -Path $path -AclObject $acl
}

function Restore-UserInheritance([string]$Sam) {
    $user = Get-ADUser -Identity $Sam
    Set-ADUser -Identity $user -Clear adminCount
    $path = "AD:\$($user.DistinguishedName)"
    $acl = Get-Acl -Path $path
    if ($acl.AreAccessRulesProtected) {
        $acl.SetAccessRuleProtection($false, $false)
        Set-Acl -Path $path -AclObject $acl
    }
}

function Invoke-SdProp {
    # Ask the PDC emulator to run SDProp now instead of waiting up to 60 minutes.
    $rootDse = [ADSI]"LDAP://$($domain.PDCEmulator)/RootDSE"
    $rootDse.Put('runProtectAdminGroupsTask', 1)
    $rootDse.SetInfo()
}

function Reset-Lab {
    Initialize-OrganizationalUnit 'Corp' $domainDn
    Initialize-OrganizationalUnit 'Users' $root
    Initialize-OrganizationalUnit 'Sales' $users
    Initialize-OrganizationalUnit 'Engineering' $users
    Initialize-OrganizationalUnit 'IT' $users

    if (-not (Get-ADGroup -LDAPFilter "(sAMAccountName=$helpDeskGroup)")) {
        New-ADGroup -Name $helpDeskGroup -SamAccountName 'Help Desk' -GroupScope Global -GroupCategory Security -Path $itStaff
    }
    Initialize-User $technician 'Sam Hill (Help Desk)' $itStaff
    Initialize-User $salesRep 'Sofia Lee' $sales
    Initialize-User $salesManager 'Ming Chen' $sales
    Initialize-User $engineer 'Elena Ruiz' $engineering
    if (-not (Get-ADGroupMember $helpDeskGroup | Where-Object SamAccountName -eq $technician)) {
        Add-ADGroupMember -Identity $helpDeskGroup -Members $technician
    }

    # Account Operators is a protected group (RID 548).
    $accountOperators = Get-ADGroup -Identity 'S-1-5-32-548'
    if (Get-ADGroupMember $accountOperators | Where-Object SamAccountName -eq $salesManager) {
        Remove-ADGroupMember -Identity $accountOperators -Members $salesManager -Confirm:$false
    }
    Restore-UserInheritance $salesManager

    foreach ($dn in $domainDn, $root, $users, $sales, $engineering) { Remove-HelpDeskRules $dn }
    Set-ADOrganizationalUnit -Identity $sales -ProtectedFromAccidentalDeletion $true
    Add-Rule $sales (New-ResetRule Allow)

    Set-Content -Path $stateFile -Value (@{ Scenario = 0 } | ConvertTo-Json)
    Write-Output 'Reset complete. Help Desk can reset passwords for Sales users.'
}

function Invoke-Break([int]$Number) {
    Reset-Lab | Out-Null

    switch ($Number) {
        1 {
            Remove-HelpDeskRules $sales
            Add-Rule $engineering (New-ResetRule Allow)
        }
        2 { Add-Rule $sales (New-ResetRule Deny) }
        3 {
            $accountOperators = Get-ADGroup -Identity 'S-1-5-32-548'
            # The leftover migration access: a protected group. SDProp then stamps adminCount=1
            # on m.chen, turns off inheritance, and resets the account's permissions every hour.
            Add-ADGroupMember -Identity $accountOperators -Members $salesManager
            Invoke-SdProp
            $deadline = (Get-Date).AddMinutes(3)
            while ((Get-ADUser $salesManager -Properties adminCount).adminCount -ne 1 -and (Get-Date) -lt $deadline) {
                Start-Sleep -Seconds 5
            }
        }
    }

    Set-Content -Path $stateFile -Value (@{ Scenario = $Number } | ConvertTo-Json)
    Write-Output ''
    Write-Output $tickets[$Number]
    Write-Output ''
    Write-Output 'To test as Sam, open PowerShell as CORP\hd.sam. Reset his password first, then:'
    Write-Output '  runas /user:CORP\hd.sam powershell.exe'
    Write-Output 'When you think it''s fixed, run:  C:\Lab\Invoke-Lab.ps1 -Action Verify'
}

function Test-PasswordReset([string]$Identity, [pscredential]$Credential, [bool]$ShouldSucceed) {
    try {
        Set-ADAccountPassword -Identity $Identity -Reset -NewPassword (New-LabPassword) `
            -Credential $Credential -Server $domain.PDCEmulator
    } catch {
        $accessDenied = $_.Exception -is [System.UnauthorizedAccessException] -or
            $_.CategoryInfo.Category -eq 'PermissionDenied' -or
            $_.FullyQualifiedErrorId -match '^ActiveDirectoryServer:(5|50|8344)(,|$)'
        if (-not $accessDenied) { throw }
        if ($ShouldSucceed) {
            Write-Fail "Help Desk can't reset $Identity."
            return $false
        }
        Write-Pass "Help Desk can't reset $Identity, as intended."
        return $true
    }
    if ($ShouldSucceed) {
        Write-Pass "Help Desk can reset $Identity."
        return $true
    }
    Write-Fail "Help Desk can reset $Identity. Delegation must cover Sales users only."
    return $false
}

function Test-Lab {
    $scenario = 0
    if (Test-Path $stateFile) { $scenario = (Get-Content $stateFile -Raw | ConvertFrom-Json).Scenario }
    if ($scenario) { Write-Output "Checking scenario $scenario." }
    $failed = 0

    $password = New-LabPassword
    $credential = [pscredential]::new("CORP\$technician", $password)
    Set-ADAccountPassword -Identity $technician -Reset -NewPassword $password -Server $domain.PDCEmulator
    Enable-ADAccount -Identity $technician -Server $domain.PDCEmulator

    if (-not (Test-PasswordReset $salesRep $credential $true)) { $failed++ }
    if (-not (Test-PasswordReset $salesManager $credential $true)) {
        $failed++
        $manager = Get-ADUser $salesManager -Properties adminCount
        if ($manager.adminCount -eq 1) {
            Write-Hint 'Check m.chen''s adminCount attribute and whether its permissions inherit from the OU.'
        }
    }
    if (-not (Test-PasswordReset $engineer $credential $false)) { $failed++ }
    if (-not (Test-PasswordReset 'Administrator' $credential $false)) { $failed++ }

    $accountOperators = Get-ADGroup -Identity 'S-1-5-32-548'
    if (Get-ADGroupMember $accountOperators | Where-Object SamAccountName -eq $salesManager) {
        Write-Fail 'm.chen is still in Account Operators. A Sales user doesn''t need it.'
        $failed++
    }

    $groupMembers = Get-ADGroupMember $helpDeskGroup
    if (@($groupMembers).Count -ne 1 -or $groupMembers.SamAccountName -ne $technician) {
        Write-Fail 'Change the permissions, not the Help Desk group''s membership.'
        $failed++
    }

    if ($failed -gt 0) {
        Write-Hint 'Use Active Directory Users and Computers > View > Advanced Features, then a user''s'
        Write-Hint 'Security > Advanced > Effective Access tab, with Help Desk as the user or group.'
        throw "$failed check(s) failed. Keep investigating, then rerun Verify."
    }
    Write-Pass 'All checks passed. Help Desk can reset Sales passwords, and nothing else.'
}

switch ($Action) {
    'Reset'  { Reset-Lab }
    'Break'  { Invoke-Break $Scenario }
    'Verify' { Test-Lab }
}
