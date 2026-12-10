## Detect-CVE-2026-142748

[`Detect-CVE-2026-142748.ps1`](Detect-CVE-2026-142748.ps1) inventories local IIS and classic ASP.NET and checks the 32-bit and 64-bit System.Web.dll files against provisional version thresholds on Windows Server 2016, 2019, 2022, and 2025. A below-threshold DLL can flag a host even when IIS is stopped. The script does not test internet exposure or install patches. Treat its results as triage, not proof of vulnerability or patch status; verify the applicable update with Microsoft.


## Microsoft 365 / Entra ID administrator role report

[`O365adminpull.ps1`](O365adminpull.ps1) uses Microsoft Graph to report active and Privileged Identity Management (PIM)-eligible Entra directory role assignments. It lists direct user assignments and expands group-based assignments to user members. It writes a detailed role report and a per-user summary to `C:\Temp\O365Admins`. It can install missing Graph PowerShell modules for the current user and requires sign-in with consent to the requested read scopes. The report skips unresolved principals and non-user/group principals; keep the exported administrator inventory out of Git.

## Active Directory bulk password reset

[`Reset-AllADPasswords.ps1`](Reset-AllADPasswords.ps1) requires Windows PowerShell 5.1 and the ActiveDirectory module.

- **Dry run (default):** Run `.\Reset-AllADPasswords.ps1` without `-Execute` to see which enabled on-premises AD users would be affected. It displays those accounts, exports them to `Inventory.csv`, and records the run in `Activity.log` and `Transcript.log`. **No passwords are changed.**
- **Live reset:** The `-Execute` switch is required to change passwords. It attempts to reset all enabled users in scope, including privileged accounts and service accounts, and writes generated passwords to a **plaintext** `Passwords.csv`. Review the dry-run inventory and service dependencies first. A reported failure can still mean the password changed if a subsequent step failed; check `ResetApplied` in `Results.csv`.

By default, output goes to a timestamped run folder under `C:\Temp\AD-PasswordReset`. Keep the inventory, logs, and password CSV out of Git.
