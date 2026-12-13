# 03 - Detection rule catalogue

> Generated from `rules/catalog.json` by `scripts/build_coverage.py`. Edit the catalogue, not this file.

**15 rules** covering **11 ATT&CK techniques**. Wazuh XML: [`rules/wazuh/local_rules.xml`](../rules/wazuh/local_rules.xml) · Sigma: [`rules/sigma/`](../rules/sigma/) · Tuning: [`rules/wazuh/local_rules_tuning.xml`](../rules/wazuh/local_rules_tuning.xml)

## Summary

| ID | Wazuh rule | Level | Severity | Detection | ATT&CK | Log source |
|----|-----------:|------:|----------|-----------|--------|------------|
| R01 | 100100 | 10 | Medium | SSH brute force | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Ubuntu /var/log/auth.log (sshd) |
| R02 | 100101 | 13 | High | SSH login success after brute force | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1078](https://attack.mitre.org/techniques/T1078/) | Ubuntu /var/log/auth.log (sshd) |
| R03 | 100110 | 10 | Medium | Windows logon brute force (RDP/SMB) | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Windows Security log |
| R04 | 100111 | 13 | High | Windows logon success after brute force | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1078](https://attack.mitre.org/techniques/T1078/) | Windows Security log |
| R05 | 100120 | 10 | Medium | Port scan detected by Suricata | [T1046](https://attack.mitre.org/techniques/T1046/) | Suricata eve.json on Ubuntu server |
| R06 | 100130 | 12 | High | Suspicious LSASS process access | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Sysmon |
| R07 | 100131 | 15 | Critical | Mimikatz execution | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Sysmon |
| R08 | 100132 | 15 | Critical | LSASS dump via comsvcs.dll MiniDump | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Sysmon |
| R09 | 100140 | 12 | High | PowerShell download cradle | [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1105](https://attack.mitre.org/techniques/T1105/) | Microsoft-Windows-PowerShell/Operational |
| R10 | 100141 | 10 | Medium | Encoded PowerShell command | [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1027](https://attack.mitre.org/techniques/T1027/) | Sysmon |
| R11 | 100150 | 8 | Low | New local user account created | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Windows Security log |
| R12 | 100151 | 12 | High | Account added to local Administrators | [T1098](https://attack.mitre.org/techniques/T1098/), [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Windows Security log |
| R13 | 100160 | 8 | Low | Scheduled task created | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Windows Security log |
| R14 | 100161 | 12 | High | Suspicious schtasks.exe /create | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Sysmon |
| R15 | 100170 | 12 | High | Security event log cleared | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | Windows Security log |

## Coverage by technique

| Technique | Name | Rules |
|-----------|------|-------|
| T1003.001 | OS Credential Dumping: LSASS Memory | R06, R07, R08 |
| T1027 | Obfuscated Files or Information | R10 |
| T1046 | Network Service Discovery | R05 |
| T1053.005 | Scheduled Task/Job: Scheduled Task | R13, R14 |
| T1059.001 | Command and Scripting Interpreter: PowerShell | R09, R10 |
| T1070.001 | Indicator Removal: Clear Windows Event Logs | R15 |
| T1078 | Valid Accounts | R02, R04 |
| T1098 | Account Manipulation | R12 |
| T1105 | Ingress Tool Transfer | R09 |
| T1110.001 | Brute Force: Password Guessing | R01, R02, R03, R04 |
| T1136.001 | Create Account: Local Account | R11, R12 |

## Rule details

### R01 - SSH brute force  (`100100`, level 10)

- **ATT&CK:** T1110.001 Brute Force: Password Guessing
- **Log source / events:** Ubuntu /var/log/auth.log (sshd) - sshd 'Failed password' (Wazuh 5760)
- **Logic:** 6+ failed SSH passwords from the same source IP within 60 s. ignore=120 stops alert floods.
- **Known false positives:** User mistyping a password repeatedly; misconfigured automation with an old key/password.
- **Sigma:** [`rules/sigma/r01_ssh_bruteforce.yml`](../rules/sigma/r01_ssh_bruteforce.yml) · **Test with:** [`simulations/kali/02-ssh-bruteforce.sh`](../simulations/kali/02-ssh-bruteforce.sh) · **Report:** [`reports/IR-001-brute-force.md`](../reports/IR-001-brute-force.md)

### R02 - SSH login success after brute force  (`100101`, level 13)

- **ATT&CK:** T1110.001 Brute Force: Password Guessing, T1078 Valid Accounts
- **Log source / events:** Ubuntu /var/log/auth.log (sshd) - sshd 'Accepted password' (Wazuh 5715) within 5 min of R01 from same IP
- **Logic:** Correlation: an R01 alert followed by a successful login from the same source IP inside 300 s.
- **Known false positives:** Legitimate user who fat-fingered their password 6 times, then got it right. Confirm with the user.
- **Sigma:** [`rules/sigma/r02_ssh_success_after_bruteforce.yml`](../rules/sigma/r02_ssh_success_after_bruteforce.yml) · **Test with:** [`simulations/kali/02-ssh-bruteforce.sh`](../simulations/kali/02-ssh-bruteforce.sh) · **Report:** [`reports/IR-001-brute-force.md`](../reports/IR-001-brute-force.md)

### R03 - Windows logon brute force (RDP/SMB)  (`100110`, level 10)

- **ATT&CK:** T1110.001 Brute Force: Password Guessing
- **Log source / events:** Windows Security log - 4625 (Wazuh 60122)
- **Logic:** 8+ failed logons from the same source IP (win.eventdata.ipAddress) within 60 s.
- **Known false positives:** Stale saved credentials on a mapped drive or service; IpAddress '-' for some local failures (excluded by same_field).
- **Sigma:** [`rules/sigma/r03_windows_logon_bruteforce.yml`](../rules/sigma/r03_windows_logon_bruteforce.yml) · **Test with:** [`simulations/kali/03-windows-bruteforce.sh`](../simulations/kali/03-windows-bruteforce.sh) · **Report:** [`reports/IR-001-brute-force.md`](../reports/IR-001-brute-force.md)

### R04 - Windows logon success after brute force  (`100111`, level 13)

- **ATT&CK:** T1110.001 Brute Force: Password Guessing, T1078 Valid Accounts
- **Log source / events:** Windows Security log - 4624 logon type 3/10 within 5 min of R03 from same IP
- **Logic:** Correlation: R03 followed by a successful network (3) or RDP (10) logon from the same source IP inside 300 s.
- **Known false positives:** Same as R02.
- **Sigma:** [`rules/sigma/r04_windows_success_after_bruteforce.yml`](../rules/sigma/r04_windows_success_after_bruteforce.yml) · **Test with:** [`simulations/kali/03-windows-bruteforce.sh`](../simulations/kali/03-windows-bruteforce.sh) · **Report:** [`reports/IR-001-brute-force.md`](../reports/IR-001-brute-force.md)

### R05 - Port scan detected by Suricata  (`100120`, level 10)

- **ATT&CK:** T1046 Network Service Discovery
- **Log source / events:** Suricata eve.json on Ubuntu server - Suricata alert (Wazuh 86601) with signature 'LAB SCAN*' or 'ET SCAN*'
- **Logic:** Custom Suricata rule sid 9000001/9000002 (50+ SYNs or 30+ UDP probes in 10 s from one source) plus Emerging Threats SCAN signatures.
- **Known false positives:** Vulnerability scanners, monitoring tools, backup software discovering hosts. Suppress approved scanner IPs (tuning T07).
- **Sigma:** [`rules/sigma/r05_suricata_portscan.yml`](../rules/sigma/r05_suricata_portscan.yml) · **Test with:** [`simulations/kali/01-portscan.sh`](../simulations/kali/01-portscan.sh) · **Report:** [`reports/IR-005-port-scan.md`](../reports/IR-005-port-scan.md)

### R06 - Suspicious LSASS process access  (`100130`, level 12)

- **ATT&CK:** T1003.001 OS Credential Dumping: LSASS Memory
- **Log source / events:** Sysmon - Sysmon 10 (ProcessAccess) TargetImage lsass.exe
- **Logic:** Handle to lsass.exe with a credential-theft access mask (0x1010, 0x1410, 0x1438, 0x143a, 0x1fffff ...) from a process that is not a core Windows service.
- **Known false positives:** AV/EDR scanning, Task Manager 'create dump file', Sysmon itself. Tuned by T01/T02.
- **Sigma:** [`rules/sigma/r06_lsass_access.yml`](../rules/sigma/r06_lsass_access.yml) · **Test with:** [`simulations/ATTACK-PLAYBOOK.md`](../simulations/ATTACK-PLAYBOOK.md) · **Report:** [`reports/IR-002-credential-dumping.md`](../reports/IR-002-credential-dumping.md)

### R07 - Mimikatz execution  (`100131`, level 15)

- **ATT&CK:** T1003.001 OS Credential Dumping: LSASS Memory
- **Log source / events:** Sysmon - Sysmon 1 (ProcessCreate) OriginalFileName mimikatz.exe
- **Logic:** Matches the PE header OriginalFileName, so renaming mimikatz.exe does not evade it.
- **Known false positives:** Essentially none outside authorised red-team work.
- **Sigma:** [`rules/sigma/r07_mimikatz_execution.yml`](../rules/sigma/r07_mimikatz_execution.yml) · **Test with:** [`simulations/ATTACK-PLAYBOOK.md`](../simulations/ATTACK-PLAYBOOK.md) · **Report:** [`reports/IR-002-credential-dumping.md`](../reports/IR-002-credential-dumping.md)

### R08 - LSASS dump via comsvcs.dll MiniDump  (`100132`, level 15)

- **ATT&CK:** T1003.001 OS Credential Dumping: LSASS Memory
- **Log source / events:** Sysmon - Sysmon 1 command line contains comsvcs + MiniDump / #24
- **Logic:** Living-off-the-land dump with rundll32 + comsvcs.dll - catches dumping even without Mimikatz on disk.
- **Known false positives:** Very rare; some troubleshooting scripts. Always investigate.
- **Sigma:** [`rules/sigma/r08_comsvcs_minidump.yml`](../rules/sigma/r08_comsvcs_minidump.yml) · **Test with:** [`simulations/ATTACK-PLAYBOOK.md`](../simulations/ATTACK-PLAYBOOK.md) · **Report:** [`reports/IR-002-credential-dumping.md`](../reports/IR-002-credential-dumping.md)

### R09 - PowerShell download cradle  (`100140`, level 12)

- **ATT&CK:** T1059.001 Command and Scripting Interpreter: PowerShell, T1105 Ingress Tool Transfer
- **Log source / events:** Microsoft-Windows-PowerShell/Operational - 4104 (Script Block Logging)
- **Logic:** Same script block contains a download primitive (Net.WebClient, DownloadString, Invoke-WebRequest, iwr, BITS ...) AND either IEX/Invoke-Expression or a URL. Script block logging records the de-obfuscated code, so -enc does not hide it.
- **Known false positives:** Admin scripts installing modules, package managers, Windows Update helpers. Tuned by T06.
- **Sigma:** [`rules/sigma/r09_powershell_download_cradle.yml`](../rules/sigma/r09_powershell_download_cradle.yml) · **Test with:** [`simulations/windows/05-powershell-download.ps1`](../simulations/windows/05-powershell-download.ps1) · **Report:** [`reports/IR-003-powershell-download.md`](../reports/IR-003-powershell-download.md)

### R10 - Encoded PowerShell command  (`100141`, level 10)

- **ATT&CK:** T1059.001 Command and Scripting Interpreter: PowerShell, T1027 Obfuscated Files or Information
- **Log source / events:** Sysmon - Sysmon 1 powershell.exe/pwsh.exe with -e/-enc/-EncodedCommand + base64
- **Logic:** Any abbreviation of -EncodedCommand followed by a base64 blob of 20+ characters.
- **Known false positives:** Management agents (SCCM, Intune, some RMM tools) use -EncodedCommand legitimately. Tuned by T05.
- **Sigma:** [`rules/sigma/r10_encoded_powershell.yml`](../rules/sigma/r10_encoded_powershell.yml) · **Test with:** [`simulations/windows/05-powershell-download.ps1`](../simulations/windows/05-powershell-download.ps1) · **Report:** [`reports/IR-003-powershell-download.md`](../reports/IR-003-powershell-download.md)

### R11 - New local user account created  (`100150`, level 8)

- **ATT&CK:** T1136.001 Create Account: Local Account
- **Log source / events:** Windows Security log - 4720
- **Logic:** Any local account creation. Low severity alone; escalates in context with R12.
- **Known false positives:** Helpdesk / provisioning. In a real estate, exclude the provisioning service account.
- **Sigma:** [`rules/sigma/r11_local_user_created.yml`](../rules/sigma/r11_local_user_created.yml) · **Test with:** [`simulations/windows/06-persistence.ps1`](../simulations/windows/06-persistence.ps1) · **Report:** [`reports/IR-004-persistence.md`](../reports/IR-004-persistence.md)

### R12 - Account added to local Administrators  (`100151`, level 12)

- **ATT&CK:** T1098 Account Manipulation, T1136.001 Create Account: Local Account
- **Log source / events:** Windows Security log - 4732 with TargetSid S-1-5-32-544
- **Logic:** Membership change of the built-in Administrators group (SID match, so it works on non-English Windows).
- **Known false positives:** Approved admin changes - check against change tickets.
- **Sigma:** [`rules/sigma/r12_added_to_administrators.yml`](../rules/sigma/r12_added_to_administrators.yml) · **Test with:** [`simulations/windows/06-persistence.ps1`](../simulations/windows/06-persistence.ps1) · **Report:** [`reports/IR-004-persistence.md`](../reports/IR-004-persistence.md)

### R13 - Scheduled task created  (`100160`, level 8)

- **ATT&CK:** T1053.005 Scheduled Task/Job: Scheduled Task
- **Log source / events:** Windows Security log - 4698 (needs 'Audit Other Object Access Events')
- **Logic:** Any new scheduled task. Noisy by nature - built-in Microsoft and updater tasks tuned out by T03/T04.
- **Known false positives:** Windows Update, Edge/OneDrive/Google updaters, software installers.
- **Sigma:** [`rules/sigma/r13_scheduled_task_created.yml`](../rules/sigma/r13_scheduled_task_created.yml) · **Test with:** [`simulations/windows/06-persistence.ps1`](../simulations/windows/06-persistence.ps1) · **Report:** [`reports/IR-004-persistence.md`](../reports/IR-004-persistence.md)

### R14 - Suspicious schtasks.exe /create  (`100161`, level 12)

- **ATT&CK:** T1053.005 Scheduled Task/Job: Scheduled Task
- **Log source / events:** Sysmon - Sysmon 1 schtasks.exe /create with user-writable path or script host
- **Logic:** Task action points to Users\Public, AppData, Temp, ProgramData or Downloads, or launches powershell/cmd /c/mshta/rundll32/wscript.
- **Known false positives:** Some installers stage in ProgramData. Review the task action.
- **Sigma:** [`rules/sigma/r14_suspicious_schtasks.yml`](../rules/sigma/r14_suspicious_schtasks.yml) · **Test with:** [`simulations/windows/06-persistence.ps1`](../simulations/windows/06-persistence.ps1) · **Report:** [`reports/IR-004-persistence.md`](../reports/IR-004-persistence.md)

### R15 - Security event log cleared  (`100170`, level 12)

- **ATT&CK:** T1070.001 Indicator Removal: Clear Windows Event Logs
- **Log source / events:** Windows Security log - 1102
- **Logic:** Always logged by Windows regardless of audit policy. Because logs were already forwarded, the SIEM keeps the evidence the attacker tried to delete.
- **Known false positives:** Rare: admins clearing logs on a lab/test box.
- **Sigma:** [`rules/sigma/r15_security_log_cleared.yml`](../rules/sigma/r15_security_log_cleared.yml) · **Test with:** [`simulations/windows/06-persistence.ps1`](../simulations/windows/06-persistence.ps1) · **Report:** [`reports/IR-004-persistence.md`](../reports/IR-004-persistence.md)

