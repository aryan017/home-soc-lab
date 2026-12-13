# IR-004 - Persistence & defense evasion

| | |
|---|---|
| **Incident ID** | IR-004 |
| **Date detected** | 2026-12-01 (lab simulation) |
| **Analyst** | &lt;your name&gt; |
| **Severity** | High |
| **Status** | Closed - simulated |
| **ATT&CK** | T1136.001 Local Account, T1098 Account Manipulation, T1053.005 Scheduled Task, T1070.001 Clear Windows Event Logs |
| **Rules** | R11 (100150), R12 (100151), R13 (100160), R14 (100161), R15 (100170) |

## 1. Executive summary
On the Windows endpoint, a new local account (`svc-backup`) was created and added to the local Administrators group, a scheduled task was registered to run PowerShell on a schedule, and finally the Security event log was cleared. This is a textbook persistence + anti-forensics sequence. Every step alerted in Wazuh, and because logs were forwarded in real time, clearing the local log did **not** destroy the evidence.

## 2. Timeline (UTC)
| Time | Event | Source | Rule |
|------|-------|--------|------|
| 13:05:01 | Local user `svc-backup` created | Security 4720 | R11 (100150) |
| 13:05:02 | `svc-backup` added to Administrators (SID S-1-5-32-544) | Security 4732 | R12 (100151) |
| 13:05:03 | Scheduled task `LabUpdater` registered (runs powershell every 15 min as SYSTEM) | Security 4698 | R13 (100160) |
| 13:05:03 | schtasks.exe /create with powershell action | Sysmon 1 | R14 (100161) |
| 13:05:05 | Security event log cleared | Security 1102 | R15 (100170) |

## 3. Indicators of compromise
| Type | Value | Notes |
|------|-------|-------|
| Account | svc-backup | Service-like name to blend in |
| Group change | Added to local Administrators | Privilege persistence |
| Scheduled task | LabUpdater, action = powershell.exe, runas SYSTEM | Execution persistence |
| Event | 1102 (log cleared) | Anti-forensics |

## 4. Evidence
- Wazuh alerts 100150/100151/100160/100161/100170 (screenshots).
- `net user svc-backup`, `net localgroup Administrators`, `schtasks /query /tn LabUpdater /v`.
- The 1102 alert in Wazuh despite the local Security log being empty afterwards - the key evidence point.
- Start times in `testing/attack-log.csv` (test T04).

## 5. Root cause
An actor with administrative rights established multiple persistence mechanisms and attempted to cover tracks. Presence of these actions together (rather than a single admin task) is what makes it suspicious.

## 6. Impact
Persistent administrative access via a rogue account and a SYSTEM scheduled task; local audit trail destroyed. A real incident would require assuming full host compromise.

## 7. Containment & remediation
1. Disable/delete `svc-backup`; remove the `LabUpdater` task (`06-persistence.ps1 -Cleanup`).
2. Audit all local accounts and Administrators membership across the estate.
3. Forward all logs off-host (already done here) and alert on 1102 specifically.
4. Investigate how admin rights were obtained (ties back to IR-002/IR-003).

## 8. Detection gaps / tuning
- R11/R13 are low severity and noisy on their own (legitimate provisioning, Windows updater tasks). The value is correlation: new admin + scheduled task + log clear in minutes. Built-in Microsoft/updater tasks are suppressed by tuning T03/T04.
- Consider a higher-severity correlation rule that fires when R11, R12 and R15 occur on the same host within a short window.

## 9. Lessons learned
Rule R15 proves the core design principle of the lab: once logs leave the endpoint, an attacker clearing local logs only creates *another* alert instead of hiding. Forwarding first is what makes anti-forensics backfire.
