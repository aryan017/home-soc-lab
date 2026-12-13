# Resume material

Fill the `[x]` placeholders with your own measured numbers from `scripts/analyze_alerts.py`. Don't claim a figure you haven't measured - interviewers will ask how you got it, and this repo is designed so you can answer.

## Bullets (pick 2-3)

- Built a 4-VM home SOC (Wazuh SIEM, Windows+Sysmon endpoint, Ubuntu+Suricata server, Kali attacker) and authored **15 custom detection rules mapped to 11 MITRE ATT&CK techniques**, covering brute force, LSASS credential dumping, malicious PowerShell, account and scheduled-task persistence, and log clearing.

- Emulated 5 attack chains with nmap, hydra and Atomic Red Team, then wrote **5 incident reports** with timelines, IOCs, evidence, root-cause analysis and containment steps.

- Measured detection latency across 3+ runs per rule (**median time-to-detect [x]s**) and **cut false positives by [x]% through documented rule tuning while retaining 100% of true-positive detections**.

- Authored portable **Sigma rules** alongside Wazuh rules and produced an **ATT&CK Navigator coverage layer**, plus a dashboard tracking alerts by severity, top source IPs and failed logins over time.

- Enabled and tuned the log pipeline end to end: Sysmon, Windows Security auditing, PowerShell Script Block Logging, Linux auth and Suricata IDS, forwarded over encrypted agent channels to a central SIEM.

## How to back each claim in an interview
| Claim | Evidence in this repo |
|-------|-----------------------|
| 15 rules / 11 techniques | `docs/03-detection-rules.md`, `attack-navigator/soc-lab-coverage.json` |
| 5 attacks / reports | `simulations/ATTACK-PLAYBOOK.md`, `reports/IR-00*.md` |
| time-to-detect | `testing/ttd-results.csv` (from `analyze_alerts.py ttd`) |
| false-positive reduction | `testing/tuning-log.csv` + `analyze_alerts.py fp` output |
| tuning kept true positives | the `fp` command warns if any were lost |

## Talking points
- **Why forward logs before attacking?** So clearing the local log (R15) creates another alert instead of hiding evidence.
- **Why detect Mimikatz by PE metadata?** Renaming the binary defeats a filename rule; `OriginalFileName` survives (R07).
- **How do you avoid alert fatigue?** Specific level-0 tuning rules per confirmed false positive, measured before/after - never by deleting a detection.
- **How is coverage tracked?** `rules/catalog.json` is the source of truth; `build_coverage.py` regenerates the Navigator layer and `validate.py` fails CI if rules and catalogue drift.
