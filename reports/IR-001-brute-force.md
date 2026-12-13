# IR-001 - SSH & RDP/SMB brute force

| | |
|---|---|
| **Incident ID** | IR-001 |
| **Date detected** | 2026-12-01 (lab simulation) |
| **Analyst** | &lt;your name&gt; |
| **Severity** | High (R02/R04 fired - confirmed access) |
| **Status** | Closed - simulated |
| **ATT&CK** | T1110.001 Password Guessing, T1078 Valid Accounts |
| **Rules** | R01 (100100), R02 (100101), R03 (100110), R04 (100111) |

> This is a lab incident report written against a self-run simulation. The structure (summary, timeline, IOCs, evidence, root cause, impact, response, lessons) is the one to reuse for every report in this folder. Replace the sample values with what you actually observed.

## 1. Executive summary
An external host (`10.10.10.40`, the lab Kali VM) made 20+ failed authentication attempts in under a minute against both the Ubuntu server (SSH) and the Windows endpoint (SMB), then logged in successfully to the Ubuntu server using a valid account. Wazuh detected the brute force within seconds and raised a high-severity correlation alert when the successful login followed. In a real environment this would be treated as a compromised credential requiring immediate password reset and session termination.

## 2. Timeline (UTC)
| Time | Event | Source | Rule |
|------|-------|--------|------|
| 10:15:02 | First failed SSH password for `labadmin` from 10.10.10.40 | auth.log | - |
| 10:15:07 | 6th failed password within 60 s - **brute force alert** | Wazuh | R01 (100100) |
| 10:15:19 | 21st failed password, then `Accepted password` for `labadmin` | auth.log | - |
| 10:15:21 | **Login success after brute force** | Wazuh | R02 (100101) |
| 10:22:40 | 8 failed SMB logons (4625) from 10.10.10.40 | Security 4625 | R03 (100110) |
| 10:22:48 | Successful network logon (4624 type 3) for `labuser` | Security 4624 | R04 (100111) |

*Time-to-detect: R01 ≈ 5 s from first failure; R02 ≈ 2 s from the successful login (`scripts/analyze_alerts.py ttd`).*

## 3. Indicators of compromise
| Type | Value | Notes |
|------|-------|-------|
| Source IP | 10.10.10.40 | Origin of all attempts (lab Kali) |
| Account | labadmin (Ubuntu), labuser (Windows) | Targeted accounts |
| Tool | hydra | SSH module, 4 parallel tasks |
| Pattern | 20+ failures then 1 success, same source, < 60 s | Classic online brute force |

## 4. Evidence
- Wazuh alerts for rule IDs 100100/100101/100110/100111 (export from Security Events, screenshot in `screenshots/`).
- Ubuntu: `sudo grep 'Failed password' /var/log/auth.log | tail -30` and the single `Accepted password` line.
- Windows: `Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625}` showing repeated failures with `IpAddress = 10.10.10.40`.
- Attack start times: `testing/attack-log.csv` (test IDs T01, T02).

## 5. Root cause
Password authentication was exposed to the (lab) network and the account used a guessable password. The successful login indicates the password was in the attacker's list.

## 6. Impact
Simulated compromise of `labadmin` on the Ubuntu server. No lateral movement was performed in this test. Had this been real, the attacker would have an interactive session as a valid user.

## 7. Containment & remediation (what you would do)
1. Force-reset the affected account's password; kill active sessions (`pkill -u labadmin`, or disable the Windows account).
2. Block the source IP at the firewall.
3. Enforce key-based SSH auth (`PasswordAuthentication no`) and account lockout on Windows (`net accounts /lockoutthreshold:5`).
4. Add `fail2ban`/rate-limiting on the Ubuntu host.
5. Review whether the account has privileges that need rotating elsewhere.

## 8. Detection gaps / tuning
- R01/R03 fire on volume; a slow "low-and-slow" spray under the threshold would evade them. Consider a second rule with a longer timeframe and higher count for distributed guessing.
- 4625 events sometimes lack `IpAddress` for non-network logons; R03 only counts those with an IP (by design).

## 9. Lessons learned
Forwarding auth logs before the attack meant the brute force and the follow-on login were both captured and correlated automatically. The "success after brute force" rule (R02/R04) is what turns noise into an actionable, high-severity alert.
