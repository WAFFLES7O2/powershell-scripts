
#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Bulk Active Directory Password Reset

.DESCRIPTION
    Resets passwords for ALL enabled AD user accounts.

    Includes:
    - Domain Admins
    - Privileged users
    - Service accounts
    - Standard users

    Features:
    - Unique random 24-character passwords
    - Plaintext CSV password export
    - Progress bar
    - Detailed logging
    - Dry-run mode (default)
    - Resume capability
    - Optional force password change at next logon

    WARNING:
    This script can reset passwords for every enabled
    user account in the Active Directory domain.

.EXAMPLE
    .\Reset-AllADPasswords.ps1

    Preview all enabled accounts.

.EXAMPLE
    .\Reset-AllADPasswords.ps1 -Execute

    Execute password resets.

.EXAMPLE
    .\Reset-AllADPasswords.ps1 -Execute -ForceChangeAtLogon

    Execute resets and require password changes.

.EXAMPLE
    .\Reset-AllADPasswords.ps1 -Execute -ResumeRunId "20261106_120000"

    Resume a previous execution.
#>

[CmdletBinding()]
param(
    [switch]$Execute,

    [switch]$ForceChangeAtLogon,

    [string]$OutputPath = "C:\Temp\AD-PasswordReset",

    [ValidateRange(16,128)]
    [int]$PasswordLength = 24,

    [string]$ResumeRunId = ""
)

$ErrorActionPreference = "Stop"

Import-Module ActiveDirectory -ErrorAction Stop

# --------------------------------------------------
# INITIALIZE
# --------------------------------------------------

$RunId = if ($ResumeRunId) {
    $ResumeRunId
} else {
    Get-Date -Format "yyyyMMdd_HHmmss"
}

$RunFolder = Join-Path $OutputPath $RunId

New-Item -Path $RunFolder -ItemType Directory -Force |
    Out-Null

$InventoryFile = Join-Path $RunFolder "Inventory.csv"
$PasswordFile  = Join-Path $RunFolder "Passwords.csv"
$ResultsFile   = Join-Path $RunFolder "Results.csv"
$LogFile       = Join-Path $RunFolder "Activity.log"
$TranscriptFile = Join-Path $RunFolder "Transcript.log"

# Restrict access to sensitive output.
# Administrators and SYSTEM retain access.

$CurrentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

$Acl = New-Object System.Security.AccessControl.DirectorySecurity
$Acl.SetAccessRuleProtection($true,$false)

foreach ($SidValue in @(
    $CurrentSid,
    "S-1-5-32-544",
    "S-1-5-18"
)) {
    $Sid = New-Object System.Security.Principal.SecurityIdentifier($SidValue)

    $Rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $Sid,
        "FullControl",
        "ContainerInherit,ObjectInherit",
        "None",
        "Allow"
    )

    $Acl.AddAccessRule($Rule)
}

Set-Acl -Path $RunFolder -AclObject $Acl

Start-Transcript -Path $TranscriptFile -Append | Out-Null

# --------------------------------------------------
# LOGGING
# --------------------------------------------------

function Write-Log {

    param(
        [string]$Message,
        [ValidateSet("INFO","SUCCESS","WARNING","ERROR")]
        [string]$Level = "INFO"
    )

    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

    $Entry = "[$Timestamp] [$Level] $Message"

    Add-Content -Path $LogFile -Value $Entry

    $Color = switch ($Level) {
        "SUCCESS" { "Green" }
        "WARNING" { "Yellow" }
        "ERROR"   { "Red" }
        default   { "Cyan" }
    }

    Write-Host $Entry -ForegroundColor $Color
}

# --------------------------------------------------
# SECURE RANDOM PASSWORD GENERATOR
# --------------------------------------------------

function New-RandomPassword {

    param(
        [int]$Length = 24
    )

    $Upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    $Lower = "abcdefghjkmnpqrstuvwxyz"
    $Numbers = "23456789"
    $Special = "!@#$%^&*-_=+?"

    $All = $Upper + $Lower + $Numbers + $Special

    $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()

    try {
        function Get-RandomIndex {
            param(
                [int]$Maximum,
                [System.Security.Cryptography.RandomNumberGenerator]$Generator
            )

            # Rejection sampling avoids modulo bias.
            $Limit = 256 - (256 % $Maximum)
            $Buffer = New-Object byte[] 1

            do {
                $Generator.GetBytes($Buffer)
            } while ([int]$Buffer[0] -ge $Limit)

            return ([int]$Buffer[0] % $Maximum)
        }

        $Chars = New-Object 'System.Collections.Generic.List[char]'

        foreach ($Set in @($Upper,$Lower,$Numbers,$Special)) {
            $Index = Get-RandomIndex -Maximum $Set.Length -Generator $Rng
            $Chars.Add($Set[$Index])
        }

        while ($Chars.Count -lt $Length) {
            $Index = Get-RandomIndex -Maximum $All.Length -Generator $Rng
            $Chars.Add($All[$Index])
        }

        # Cryptographically random shuffle.
        for ($i = $Chars.Count - 1; $i -gt 0; $i--) {
            $j = Get-RandomIndex -Maximum ($i + 1) -Generator $Rng

            $Temp = $Chars[$i]
            $Chars[$i] = $Chars[$j]
            $Chars[$j] = $Temp
        }

        return -join $Chars
    }
    finally {
        $Rng.Dispose()
    }
}

# --------------------------------------------------
# CSV OUTPUT HELPERS
# --------------------------------------------------

function Add-CsvRecord {

    param(
        [string]$Path,
        [PSCustomObject]$Record
    )

    if (Test-Path $Path) {
        $Record |
            Export-Csv -Path $Path -NoTypeInformation `
                -Encoding UTF8 -Append
    }
    else {
        $Record |
            Export-Csv -Path $Path -NoTypeInformation `
                -Encoding UTF8
    }
}

# --------------------------------------------------
# LOAD USERS
# --------------------------------------------------

try {

    Write-Log "Starting AD password reset utility."
    Write-Log "Run ID: $RunId"
    Write-Log "Execution enabled: $Execute"

    if ($ResumeRunId) {

        if (-not $Execute) {
            throw "Resume requires -Execute."
        }

        if (-not (Test-Path $InventoryFile)) {
            throw "Cannot resume: Inventory.csv missing."
        }

        Write-Log "Loading previous inventory."

        $Users = @(Import-Csv $InventoryFile)
    }
    else {

        Write-Log "Querying all enabled AD users."

        $Users = @(
            Get-ADUser -Filter 'Enabled -eq $true' `
                -Properties UserPrincipalName,Enabled |
                Sort-Object SamAccountName |
                Select-Object SamAccountName,
                              UserPrincipalName,
                              DistinguishedName,
                              Enabled
        )

        $Users |
            Export-Csv -Path $InventoryFile `
                -NoTypeInformation -Encoding UTF8
    }

    $TotalUsers = $Users.Count

    Write-Log "Total enabled AD users: $TotalUsers"

    if ($TotalUsers -eq 0) {
        Write-Log "No users found." "WARNING"
        return
    }

    # ----------------------------------------------
    # DRY RUN
    # ----------------------------------------------

    if (-not $Execute) {

        Write-Log "DRY RUN: No passwords will be changed." "WARNING"

        $Users |
            Select-Object SamAccountName,
                          UserPrincipalName,
                          DistinguishedName |
            Format-Table -AutoSize

        Write-Log "Inventory exported to $InventoryFile"

        return
    }

    # ----------------------------------------------
    # RESUME TRACKING
    # ----------------------------------------------

    $CompletedUsers = @{}

    if (Test-Path $ResultsFile) {

        $PreviousResults = @(Import-Csv $ResultsFile)

        foreach ($Result in $PreviousResults) {

            if ($Result.Status -eq "SUCCESS") {
                $CompletedUsers[$Result.DistinguishedName] = $true
            }
        }

        Write-Log "Previously completed accounts: $($CompletedUsers.Count)"
    }

    # ----------------------------------------------
    # PROCESS USERS
    # ----------------------------------------------

    $Processed = 0
    $SuccessCount = 0
    $FailedCount = 0
    $SkippedCount = 0

    foreach ($User in $Users) {

        $Processed++

        $Percent = [math]::Round(
            ($Processed / $TotalUsers) * 100,
            2
        )

        Write-Progress `
            -Activity "Resetting Active Directory Passwords" `
            -Status "$Processed of $TotalUsers - $($User.SamAccountName)" `
            -PercentComplete $Percent

        $Username = $User.SamAccountName
        $DN = $User.DistinguishedName
        $UPN = $User.UserPrincipalName

        if ($CompletedUsers.ContainsKey($DN)) {

            $SkippedCount++

            Write-Log "[$Processed/$TotalUsers] SKIPPED: $Username already completed."

            continue
        }

        $NewPassword = $null
        $PasswordRecorded = $false
        $ResetApplied = $false

        try {

            $NewPassword = New-RandomPassword -Length $PasswordLength

            $SecurePassword = ConvertTo-SecureString `
                -String $NewPassword `
                -AsPlainText -Force

            # Save password before resetting the account.
            # This helps recover credentials after interruption.

            $PasswordRecord = [PSCustomObject]@{
                Timestamp         = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
                RunId             = $RunId
                SamAccountName    = $Username
                UserPrincipalName = $UPN
                DistinguishedName = $DN
                NewPassword       = $NewPassword
            }

            Add-CsvRecord -Path $PasswordFile -Record $PasswordRecord
            $PasswordRecorded = $true

            Set-ADAccountPassword `
                -Identity $DN `
                -Reset `
                -NewPassword $SecurePassword `
                -ErrorAction Stop

            $ResetApplied = $true

            if ($ForceChangeAtLogon) {

                Set-ADUser `
                    -Identity $DN `
                    -ChangePasswordAtLogon $true `
                    -ErrorAction Stop
            }

            $SuccessCount++

            $Status = "SUCCESS"
            $ErrorMessage = ""

            Write-Log "[$Processed/$TotalUsers] SUCCESS: $Username ($Percent%)" "SUCCESS"

            $CompletedUsers[$DN] = $true
        }
        catch {

            $FailedCount++

            $Status = "FAILED"
            $ErrorMessage = $_.Exception.Message

            Write-Log "[$Processed/$TotalUsers] FAILED: ${Username} - $ErrorMessage" "ERROR"
        }

        # ------------------------------------------
        # RECORD RESULT
        # ------------------------------------------

        $ResultRecord = [PSCustomObject]@{
            Timestamp         = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            RunId             = $RunId
            SamAccountName    = $Username
            UserPrincipalName = $UPN
            DistinguishedName = $DN
            Status            = $Status
            PasswordRecorded  = $PasswordRecorded
            ResetApplied      = $ResetApplied
            Error             = $ErrorMessage
        }

        Add-CsvRecord -Path $ResultsFile -Record $ResultRecord
    }

    Write-Progress `
        -Activity "Resetting Active Directory Passwords" `
        -Completed

    # ----------------------------------------------
    # SUMMARY
    # ----------------------------------------------

    Write-Host ""
    Write-Host "=========================================" -ForegroundColor Cyan
    Write-Host "        AD PASSWORD RESET SUMMARY        " -ForegroundColor Cyan
    Write-Host "=========================================" -ForegroundColor Cyan

    Write-Host "Total accounts : $TotalUsers"
    Write-Host "Processed      : $Processed"
    Write-Host "Successful     : $SuccessCount" -ForegroundColor Green
    Write-Host "Failed         : $FailedCount" -ForegroundColor Red
    Write-Host "Skipped        : $SkippedCount" -ForegroundColor Yellow

    Write-Host ""
    Write-Host "Password CSV : $PasswordFile"
    Write-Host "Results CSV  : $ResultsFile"
    Write-Host "Inventory    : $InventoryFile"
    Write-Host "Activity Log : $LogFile"
    Write-Host "Transcript   : $TranscriptFile"

    Write-Host "=========================================" -ForegroundColor Cyan

}
catch {

    Write-Log "FATAL ERROR: $($_.Exception.Message)" "ERROR"

    throw
}
finally {

    Stop-Transcript | Out-Null
}
