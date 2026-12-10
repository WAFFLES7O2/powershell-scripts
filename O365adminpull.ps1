
# ==========================================================
# Microsoft 365 / Entra ID Administrator Role Report
# Includes Active, PIM Eligible, and Group-Based Assignments
# ==========================================================

$OutputPath = "C:\Temp\O365Admins"
$DetailCSV  = Join-Path $OutputPath "O365_Admin_Roles.csv"
$SummaryCSV = Join-Path $OutputPath "O365_Admin_Summary.csv"

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null

# Install required modules if missing
$Modules = @(
    "Microsoft.Graph.Authentication",
    "Microsoft.Graph.Identity.Governance",
    "Microsoft.Graph.Users",
    "Microsoft.Graph.Groups"
)

foreach ($Module in $Modules) {
    if (-not (Get-Module -ListAvailable -Name $Module)) {
        Write-Host "Installing $Module..." -ForegroundColor Yellow
        Install-Module $Module -Scope CurrentUser -Force
    }
    Import-Module $Module -ErrorAction Stop
}

# Connect to Microsoft Graph
$Scopes = @(
    "RoleManagement.Read.Directory",
    "Directory.Read.All",
    "User.Read.All",
    "Group.Read.All",
    "GroupMember.Read.All"
)

Connect-MgGraph -Scopes $Scopes -NoWelcome -ErrorAction Stop

Write-Host "`nRetrieving Entra administrator roles..." -ForegroundColor Cyan

# Get role definitions
$RoleDefinitions = @{}
Get-MgRoleManagementDirectoryRoleDefinition -All -ErrorAction Stop |
    ForEach-Object {
        $RoleDefinitions[$_.Id] = $_.DisplayName
    }

# Get active assignments
Write-Host "Retrieving active assignments..." -ForegroundColor Cyan

$Active = @(
    Get-MgRoleManagementDirectoryRoleAssignmentScheduleInstance `
        -All -ErrorAction Stop
)

# Get eligible PIM assignments
Write-Host "Retrieving PIM eligible assignments..." -ForegroundColor Cyan

$Eligible = @(
    Get-MgRoleManagementDirectoryRoleEligibilityScheduleInstance `
        -All -ErrorAction Stop
)

$Assignments = @()

foreach ($Item in $Active) {
    $Assignments += [PSCustomObject]@{
        PrincipalId      = $Item.PrincipalId
        RoleDefinitionId = $Item.RoleDefinitionId
        Status           = "Active"
        AssignmentType   = $Item.AssignmentType
        Scope            = $Item.DirectoryScopeId
        StartDate        = $Item.StartDateTime
        EndDate          = $Item.EndDateTime
    }
}

foreach ($Item in $Eligible) {
    $Assignments += [PSCustomObject]@{
        PrincipalId      = $Item.PrincipalId
        RoleDefinitionId = $Item.RoleDefinitionId
        Status           = "PIM Eligible"
        AssignmentType   = "Eligible"
        Scope            = $Item.DirectoryScopeId
        StartDate        = $Item.StartDateTime
        EndDate          = $Item.EndDateTime
    }
}

Write-Host "Assignments found: $($Assignments.Count)" -ForegroundColor Green

# Cache directory objects
$ObjectCache = @{}

function Get-Principal {
    param([string]$Id)

    if ($ObjectCache.ContainsKey($Id)) {
        return $ObjectCache[$Id]
    }

    try {
        $Obj = Get-MgDirectoryObject -DirectoryObjectId $Id -ErrorAction Stop
        $ObjectCache[$Id] = $Obj
        return $Obj
    }
    catch {
        Write-Warning "Unable to resolve principal $Id"
        return $null
    }
}

# Get-MgDirectoryObject requires the directory objects module
if (-not (Get-Module -ListAvailable Microsoft.Graph.DirectoryObjects)) {
    Install-Module Microsoft.Graph.DirectoryObjects -Scope CurrentUser -Force
}
Import-Module Microsoft.Graph.DirectoryObjects -ErrorAction Stop

$Results = [System.Collections.Generic.List[object]]::new()
$Counter = 0

foreach ($Assignment in $Assignments) {

    $Counter++

    Write-Progress `
        -Activity "Processing administrator assignments" `
        -Status "$Counter of $($Assignments.Count)" `
        -PercentComplete (($Counter / [Math]::Max($Assignments.Count,1)) * 100)

    $RoleName = $RoleDefinitions[$Assignment.RoleDefinitionId]
    if (-not $RoleName) {
        $RoleName = $Assignment.RoleDefinitionId
    }

    $Principal = Get-Principal -Id $Assignment.PrincipalId
    if (-not $Principal) { continue }

    $ODataType = $Principal.AdditionalProperties['@odata.type']

    if ($ODataType -eq '#microsoft.graph.user') {

        try {
            $User = Get-MgUser -UserId $Assignment.PrincipalId `
                -Property Id,DisplayName,UserPrincipalName,AccountEnabled `
                -ErrorAction Stop

            $Results.Add([PSCustomObject]@{
                DisplayName    = $User.DisplayName
                UPN            = $User.UserPrincipalName
                Role           = $RoleName
                Status         = $Assignment.Status
                AssignmentVia  = "Direct"
                SourceGroup    = ""
                Scope          = $Assignment.Scope
                AccountEnabled = $User.AccountEnabled
                StartDate      = $Assignment.StartDate
                EndDate        = $Assignment.EndDate
            })
        }
        catch {
            Write-Warning "Unable to retrieve user $($Assignment.PrincipalId)"
        }
    }
    elseif ($ODataType -eq '#microsoft.graph.group') {

        try {
            $Group = Get-MgGroup -GroupId $Assignment.PrincipalId -ErrorAction Stop

            # Transitive membership includes nested members where supported
            $Members = Get-MgGroupTransitiveMember `
                -GroupId $Group.Id -All -ErrorAction Stop

            foreach ($Member in $Members) {

                if ($Member.AdditionalProperties['@odata.type'] -ne '#microsoft.graph.user') {
                    continue
                }

                try {
                    $User = Get-MgUser -UserId $Member.Id `
                        -Property Id,DisplayName,UserPrincipalName,AccountEnabled `
                        -ErrorAction Stop

                    $Results.Add([PSCustomObject]@{
                        DisplayName    = $User.DisplayName
                        UPN            = $User.UserPrincipalName
                        Role           = $RoleName
                        Status         = $Assignment.Status
                        AssignmentVia  = "Group"
                        SourceGroup    = $Group.DisplayName
                        Scope          = $Assignment.Scope
                        AccountEnabled = $User.AccountEnabled
                        StartDate      = $Assignment.StartDate
                        EndDate        = $Assignment.EndDate
                    })
                }
                catch {
                    Write-Warning "Unable to retrieve group member $($Member.Id)"
                }
            }
        }
        catch {
            Write-Warning "Unable to process group $($Assignment.PrincipalId): $_"
        }
    }
    else {
        Write-Warning "Non-user/group principal: $($Assignment.PrincipalId) [$ODataType]"
    }
}

Write-Progress -Activity "Processing administrator assignments" -Completed

# Export detailed report
$Results |
    Sort-Object UPN, Role, Status |
    Export-Csv -Path $DetailCSV -NoTypeInformation -Encoding UTF8

# Generate per-user summary
$Summary = @(
    $Results |
        Group-Object UPN |
        ForEach-Object {

            $Entries = @($_.Group)
            $First = $Entries[0]

            [PSCustomObject]@{
                DisplayName    = $First.DisplayName
                UPN            = $First.UPN
                AccountEnabled = $First.AccountEnabled
                RoleCount      = @($Entries.Role | Sort-Object -Unique).Count
                Roles          = ($Entries.Role | Sort-Object -Unique) -join "; "
                ActiveRoles    = (
                    $Entries |
                    Where-Object Status -eq "Active" |
                    Select-Object -ExpandProperty Role -Unique
                ) -join "; "
                EligibleRoles  = (
                    $Entries |
                    Where-Object Status -eq "PIM Eligible" |
                    Select-Object -ExpandProperty Role -Unique
                ) -join "; "
            }
        }
)

$Summary |
    Sort-Object UPN |
    Export-Csv -Path $SummaryCSV -NoTypeInformation -Encoding UTF8

# Console summary
Write-Host "`n======================================" -ForegroundColor Green
Write-Host " Microsoft 365 Admin Report Complete"
Write-Host "======================================" -ForegroundColor Green
Write-Host "Unique administrators : $($Summary.Count)"
Write-Host "Role assignment rows  : $($Results.Count)"
Write-Host "Active rows           : $( @($Results | Where-Object Status -eq 'Active').Count )"
Write-Host "PIM eligible rows     : $( @($Results | Where-Object Status -eq 'PIM Eligible').Count )"
Write-Host ""
Write-Host "Detailed report: $DetailCSV"
Write-Host "Summary report : $SummaryCSV"

$Summary |
    Format-Table DisplayName, UPN, RoleCount, Roles -AutoSize
