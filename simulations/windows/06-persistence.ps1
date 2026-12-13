#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Attack 4 - Persistence and defense evasion using ordinary admin commands.
    Generates telemetry for R11 (4720), R12 (4732), R13/R14 (4698 + schtasks),
    and R15 (1102 - Security log cleared).

.DESCRIPTION
    Nothing malicious runs here. Each step is a standard Windows administrative
    action - creating a local user, adding it to Administrators, registering a
    scheduled task that launches notepad, and clearing the Security event log.
    In an attack these same actions establish persistence and hide tracks, which
    is exactly why the lab detects them. Run on an isolated lab VM you can roll back.

    IMPORTANT: clearing the Security log (R15) wipes local audit history. Because
    logs are already forwarded to Wazuh, the SIEM keeps the evidence - that is the
    whole point of the rule. Skip that step with -NoLogClear if you want to keep
    local logs for other tests in the same session.

.EXAMPLE
    .\06-persistence.ps1 -Run 1
    .\06-persistence.ps1 -Cleanup
#>
param(
    [int]$Run = 1,
    [string]$User = "svc-backup",           # looks plausible; delete with -Cleanup
    [string]$Password = "L@bTest-$((Get-Random -Maximum 99999))!",
    [string]$TaskName = "LabUpdater",
    [switch]$NoLogClear,
    [switch]$Cleanup
)
$ErrorActionPreference = 'Continue'

if ($Cleanup) {
    Write-Host "[*] Cleaning up persistence artifacts" -ForegroundColor Cyan
    schtasks /delete /tn $TaskName /f 2>$null
    net user $User /delete 2>$null
    Write-Host "[+] Removed user '$User' and task '$TaskName' (if they existed)."
    return
}

$startUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
Write-Host "[*] Run $Run start (UTC): $startUtc" -ForegroundColor Cyan
Write-Host "    Record as test T04-run$Run (expected rules 100150;100151;100160;100161;100170)`n"

# --- Step 1: create a local user -> R11 (4720) ------------------------------
Write-Host "[1] Creating local user '$User'" -ForegroundColor Yellow
net user $User $Password /add

# --- Step 2: add it to local Administrators -> R12 (4732) -------------------
Write-Host "[2] Adding '$User' to the local Administrators group" -ForegroundColor Yellow
net localgroup Administrators $User /add

# --- Step 3: register a scheduled task -> R13 (4698) + R14 (schtasks Sysmon) -
# Action launches notepad from a user-writable path so R14's path heuristic fires.
Write-Host "[3] Registering scheduled task '$TaskName'" -ForegroundColor Yellow
$payloadDir = "C:\Users\Public\lab"
New-Item -ItemType Directory -Path $payloadDir -Force | Out-Null
schtasks /create /tn $TaskName /tr "powershell.exe -NoProfile -Command Write-Output 'lab task ran'" `
         /sc minute /mo 15 /ru SYSTEM /f

# --- Step 4: clear the Security event log -> R15 (1102) ---------------------
if ($NoLogClear) {
    Write-Host "[4] Skipping Security log clear (-NoLogClear)" -ForegroundColor DarkYellow
} else {
    Write-Host "[4] Clearing the Security event log (forwarded logs stay safe in Wazuh)" -ForegroundColor Yellow
    wevtutil cl Security
}

Write-Host "`n[+] Done. Check the Wazuh dashboard for rule.id:(100150 OR 100151 OR 100160 OR 100161 OR 100170)." -ForegroundColor Green
Write-Host "    Run '.\06-persistence.ps1 -Cleanup' to remove the user and task."
