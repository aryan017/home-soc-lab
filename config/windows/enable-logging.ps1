#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Turns on every Windows log source the Home SOC Lab detections depend on.

.DESCRIPTION
    Run once on the Windows 10/11 endpoint from an elevated PowerShell:
        Set-ExecutionPolicy -Scope Process Bypass -Force
        .\enable-logging.ps1 -SysmonConfig .\sysmon-lab.xml

    What it does
      1. Advanced audit policy: logon, lockout, account + group management,
         other object access (scheduled tasks 4698), process creation (4688)
      2. Command line in 4688 events
      3. PowerShell Script Block Logging (4104) + module logging
      4. Bigger Security / Sysmon / PowerShell logs so nothing rolls over during tests
      5. Installs or updates Sysmon if Sysmon64.exe sits next to this script
      6. Prints a verification summary

    Audit subcategory names are English. On a non-English Windows build,
    replace them with GUIDs (auditpol /list /subcategory:* /v).
#>
param(
    [string]$SysmonConfig = "$PSScriptRoot\..\sysmon\sysmon-lab.xml",
    [string]$SysmonExe    = "$PSScriptRoot\Sysmon64.exe"
)

$ErrorActionPreference = 'Stop'
function Step($msg) { Write-Host "`n[+] $msg" -ForegroundColor Cyan }

# 1. Advanced audit policy ---------------------------------------------------
Step "Configuring advanced audit policy"
$subcategories = @(
    'Logon',                         # 4624 / 4625          -> R03, R04
    'Account Lockout',               # 4740
    'Special Logon',                 # 4672
    'User Account Management',       # 4720 / 4722 / 4738   -> R11
    'Security Group Management',     # 4732                 -> R12
    'Other Object Access Events',    # 4698                 -> R13
    'Process Creation',              # 4688 (backup for Sysmon 1)
    'Audit Policy Change',           # 4719
    'Security State Change'
)
foreach ($s in $subcategories) {
    auditpol /set /subcategory:"$s" /success:enable /failure:enable | Out-Null
    Write-Host "    audit: $s"
}

# Make sure advanced policy wins over legacy category policy
New-Item -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'SCENoApplyLegacyAuditPolicy' -Value 1 -Type DWord

# 2. Command line in 4688 ----------------------------------------------------
Step "Including command lines in process creation events (4688)"
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $k -Force | Out-Null
Set-ItemProperty -Path $k -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Type DWord

# 3. PowerShell logging ------------------------------------------------------
Step "Enabling PowerShell Script Block + Module logging"
$sb = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $sb -Force | Out-Null
Set-ItemProperty -Path $sb -Name 'EnableScriptBlockLogging' -Value 1 -Type DWord

$ml = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
New-Item -Path "$ml\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path $ml -Name 'EnableModuleLogging' -Value 1 -Type DWord
Set-ItemProperty -Path "$ml\ModuleNames" -Name '*' -Value '*' -Type String

# 4. Log sizes ---------------------------------------------------------------
Step "Increasing log sizes"
wevtutil sl Security /ms:268435456                                  # 256 MB
wevtutil sl "Microsoft-Windows-PowerShell/Operational" /ms:134217728 # 128 MB

# 5. Sysmon ------------------------------------------------------------------
Step "Sysmon"
$svc = Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue
if (-not (Test-Path $SysmonConfig)) {
    Write-Warning "Sysmon config not found at $SysmonConfig - skipping"
} elseif ($svc) {
    & "$env:windir\Sysmon64.exe" -c $SysmonConfig | Out-Null
    Write-Host "    Sysmon already installed - config updated"
} elseif (Test-Path $SysmonExe) {
    & $SysmonExe -accepteula -i $SysmonConfig | Out-Null
    Write-Host "    Sysmon installed"
} else {
    Write-Warning "Sysmon64.exe not found. Download Sysinternals Sysmon, put Sysmon64.exe next to this script and re-run."
}
if (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue) {
    wevtutil sl "Microsoft-Windows-Sysmon/Operational" /ms:268435456
}

# 6. Firewall rules so the lab attacks can reach the box ---------------------
Step "Allowing RDP and SMB inbound from the lab subnet only (10.10.10.0/24)"
Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 0
foreach ($r in @(@{n='LAB-RDP';p=3389}, @{n='LAB-SMB';p=445})) {
    if (-not (Get-NetFirewallRule -DisplayName $r.n -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $r.n -Direction Inbound -Protocol TCP -LocalPort $r.p `
            -RemoteAddress 10.10.10.0/24 -Action Allow | Out-Null
    }
}

# 7. Verify ------------------------------------------------------------------
Step "Verification"
foreach ($s in @('Logon','User Account Management','Security Group Management','Other Object Access Events','Process Creation')) {
    auditpol /get /subcategory:"$s" | Select-String -SimpleMatch $s
}
$sbOn = (Get-ItemProperty $sb).EnableScriptBlockLogging
Write-Host ("    Script Block Logging : {0}" -f ($(if ($sbOn -eq 1) {'ON'} else {'OFF'})))
Write-Host ("    Sysmon service       : {0}" -f ($(if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {'RUNNING'} else {'MISSING'})))
Write-Host ("    Wazuh agent service  : {0}" -f ($(if (Get-Service WazuhSvc -ErrorAction SilentlyContinue) {(Get-Service WazuhSvc).Status} else {'MISSING'})))
Write-Host "`nDone. Run 'gpupdate /force' or reboot so policy changes apply everywhere." -ForegroundColor Green
