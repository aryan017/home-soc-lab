# IR-002 - Credential dumping (LSASS / Mimikatz)

| | |
|---|---|
| **Incident ID** | IR-002 |
| **Date detected** | 2026-12-01 (lab simulation via Atomic Red Team) |
| **Analyst** | &lt;your name&gt; |
| **Severity** | Critical |
| **Status** | Closed - simulated |
| **ATT&CK** | T1003.001 OS Credential Dumping: LSASS Memory |
| **Rules** | R06 (100130), R07 (100131), R08 (100132) |

## 1. Executive summary
On the Windows endpoint, a process opened a handle to `lsass.exe` with an access mask associated with memory reading, and - in a second test - Mimikatz was executed. Both were generated with Atomic Red Team test T1003.001 on an isolated VM. Wazuh raised a critical alert identifying the credential-dumping attempt. Successful LSASS dumping would expose cached credentials for every account logged into the host, enabling lateral movement.

## 2. Timeline (UTC)
| Time | Event | Source | Rule |
|------|-------|--------|------|
| 11:00:03 | `rundll32.exe` invoked with `comsvcs.dll, MiniDump` against the LSASS PID | Sysmon 1 | R08 (100132) |
| 11:00:03 | Handle to lsass.exe, GrantedAccess 0x1410, source = rundll32 | Sysmon 10 | R06 (100130) |
| 11:04:20 | `mimikatz.exe` (renamed) executed - OriginalFileName still `mimikatz.exe` | Sysmon 1 | R07 (100131) |
| 11:04:21 | Handle to lsass.exe from the Mimikatz process | Sysmon 10 | R06 (100130) |

*Time-to-detect: single Sysmon event, alert within seconds of the event reaching the manager.*

## 3. Indicators of compromise
| Type | Value | Notes |
|------|-------|-------|
| Process | rundll32.exe + comsvcs.dll MiniDump | LOLBin LSASS dump |
| Process | mimikatz.exe (any name) | Detected by PE OriginalFileName |
| Sysmon 10 GrantedAccess | 0x1410 / 0x1010 / 0x143a | Memory-read masks |
| File | *.dmp in a user-writable path | Dump output (Sysmon 11) |

## 4. Evidence
- Wazuh alerts 100130/100131/100132 (screenshots).
- `Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational | ? Id -in 1,10 | select -First 10`.
- Atomic Red Team run record (`Invoke-AtomicTest T1003.001 -ShowDetailsBrief` output) and start times in `testing/attack-log.csv` (test T06).

## 5. Root cause
An attacker with local admin (or SYSTEM) accessed LSASS memory. On a real host this follows an earlier compromise - credential dumping is a post-exploitation step, so its presence implies the host is already owned.

## 6. Impact
All credentials cached in LSASS on the endpoint would be exposed: the logged-in user, any service accounts, and cached domain hashes if domain-joined. High risk of lateral movement and privilege escalation.

## 7. Containment & remediation
1. Isolate the host from the network immediately.
2. Treat every credential used on the host as compromised - reset them (user, local admin, any service accounts).
3. Hunt for the initial access that granted admin, and for signs the dump was exfiltrated.
4. Harden: enable LSASS as a Protected Process Light (RunAsPPL), enable Credential Guard where supported, and restrict local admin.
5. Rebuild the host from a known-good image.

## 8. Detection gaps / tuning
- R06 depends on the GrantedAccess mask list; attackers can request minimal rights and dump in stages. Keep the mask list current (see CAR-2019-04-004) and watch for `.dmp` creation (Sysmon 11) as a backstop.
- Legitimate AV/EDR and Task Manager also open LSASS - tuned out in `local_rules_tuning.xml` T01/T02. Verify those exclusions did not hide the test.

## 9. Lessons learned
Detecting by PE metadata (R07) rather than filename defeats the simplest evasion (renaming the binary). Layering three rules (handle access, named tool, LOLBin command line) means at least one fires even when the others are evaded.
