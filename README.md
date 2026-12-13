# Home SOC Lab with Detection Engineering

A working mini security operations centre that detects real attacks run against it in an isolated lab. Built around **Wazuh + Sysmon + Suricata**, with **15 custom detection rules** mapped to **11 MITRE ATT&CK techniques**, five incident reports, an ATT&CK Navigator coverage layer, and scripts that measure time-to-detect and false-positive reduction.

![Network diagram](diagrams/network-diagram.png)

> **Purpose & scope.** This is a defensive, educational portfolio project. Every attack is simulated against machines you own on an **isolated network** with no route to anything else. The offensive tooling is limited to standard, auditable utilities (nmap, hydra) and the **Atomic Red Team** test harness for credential-access tests. Do not point any of it at systems you don't own and have permission to test.

## What's here

| Area | Where | What |
|------|-------|------|
| Lab build | [`docs/01-lab-setup.md`](docs/01-lab-setup.md) | 4 VMs: Wazuh SIEM, Windows+Sysmon, Ubuntu+Suricata, Kali |
| Pipeline | [`docs/02-log-sources-and-pipeline.md`](docs/02-log-sources-and-pipeline.md) | How each log reaches a rule; deploy commands |
| Detection rules | [`rules/`](rules/) | 15 Wazuh rules + Sigma versions + tuning rules |
| Rule catalogue | [`docs/03-detection-rules.md`](docs/03-detection-rules.md) | Generated table of every rule, logic & false positives |
| ATT&CK coverage | [`attack-navigator/`](attack-navigator/) | Navigator layer (load at [Navigator](https://mitre-attack.github.io/attack-navigator/)) |
| Attack playbook | [`simulations/ATTACK-PLAYBOOK.md`](simulations/ATTACK-PLAYBOOK.md) | 5 attacks, how to run and what should alert |
| Incident reports | [`reports/`](reports/) | IR-001..005: timeline, IOCs, evidence, root cause, response |
| Testing & tuning | [`docs/04-testing-and-tuning.md`](docs/04-testing-and-tuning.md) | Measure TTD, cut false positives, keep true positives |
| Dashboard | [`dashboards/README.md`](dashboards/README.md) | Panels: severity, top source IPs, failed logins over time |
| Scripts | [`scripts/`](scripts/) | Coverage builder, static validator, alert analyzer |

## Detection coverage

15 rules across 11 techniques and 6 ATT&CK tactics:

| Tactic | Techniques | Rules |
|--------|-----------|-------|
| Credential Access | T1110.001, T1003.001 | R01-R04, R06-R08 |
| Discovery | T1046 | R05 |
| Execution | T1059.001 | R09, R10 |
| Persistence | T1136.001, T1053.005, T1098 | R11-R14 |
| Defense Evasion | T1027, T1070.001 | R10, R15 |
| Command & Control | T1105 | R09 |

Full table with rule logic and known false positives: [`docs/03-detection-rules.md`](docs/03-detection-rules.md).

## Quick start

1. Build the lab: [`docs/01-lab-setup.md`](docs/01-lab-setup.md).
2. Deploy configs and rules: [`docs/02-log-sources-and-pipeline.md`](docs/02-log-sources-and-pipeline.md).
3. Run attacks: [`simulations/ATTACK-PLAYBOOK.md`](simulations/ATTACK-PLAYBOOK.md).
4. Measure and tune: [`docs/04-testing-and-tuning.md`](docs/04-testing-and-tuning.md).

```bash
# Validate all detection content (rules, sigma, catalog, navigator) - no lab needed
python3 scripts/validate.py

# Rebuild the ATT&CK layer + rule catalogue after editing rules/catalog.json
python3 scripts/build_coverage.py

# After running attacks, from the manager:
sudo cp /var/ossec/logs/alerts/alerts.json ~/alerts.json
python3 scripts/analyze_alerts.py ttd   --alerts ~/alerts.json   # time-to-detect
python3 scripts/analyze_alerts.py noise --alerts ~/alerts.json   # false-positive candidates
python3 scripts/analyze_alerts.py fp                             # before/after tuning
```

## Skills demonstrated
- Log collection & parsing: Sysmon, Windows Event Logs, PowerShell Script Block Logging, syslog, Suricata eve.json
- SIEM administration and rule writing (Wazuh XML + portable Sigma)
- Alert triage: separating true from false positives, documented tuning
- Detection engineering: mapping detections to ATT&CK, measuring coverage and TTD
- Incident reporting: timelines, IOCs, evidence, root cause, containment
- Adversary emulation with standard tooling and Atomic Red Team

## Repo layout
```
home-soc-lab/
├── README.md
├── docs/            01 setup · 02 pipeline · 03 rules (generated) · 04 testing/tuning
├── config/          sysmon/ · wazuh/ (agent.conf) · windows/ (audit) · suricata/
├── rules/           catalog.json · wazuh/*.xml · sigma/*.yml
├── attack-navigator/ soc-lab-coverage.json
├── simulations/     ATTACK-PLAYBOOK.md · kali/ · windows/ · payloads/
├── reports/         IR-001 .. IR-005
├── testing/         attack-log.csv · tuning-log.csv · (ttd-results.csv)
├── dashboards/      panel build guide
├── scripts/         build_coverage.py · validate.py · analyze_alerts.py
├── tests/logtest/   sample logs for wazuh-logtest
└── diagrams/        network-diagram.svg / .png
```

See [`RESUME.md`](RESUME.md) for ready-to-use resume bullets. Licensed MIT ([`LICENSE`](LICENSE)); see [`DISCLAIMER.md`](DISCLAIMER.md) for responsible-use terms.
