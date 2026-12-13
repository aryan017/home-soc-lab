# 02 - Log sources & pipeline

How each log gets from an endpoint to a detection rule. This is the bit interviewers ask about.

## Flow

```
 Endpoint                     Collection              Manager                 Analyst
 --------                     ----------              -------                 -------
 Windows  Security log  ─┐
          Sysmon        ─┼─► Wazuh agent ──1514/tcp──► Wazuh manager ──► decoders ──► rules ──► alerts.json ──► dashboard
          PowerShell 4104┘    (eventchannel)                             (normalise)   (match)        │
                                                                                                      └─► indexer ──► Kibana-style UI
 Ubuntu   auth.log      ─┐
          Suricata eve.json┼─► Wazuh agent ──1514/tcp──► ...
                         ─┘    (syslog / json)
```

- **Agents → manager:** TCP 1514 (enrollment on 1515). Encrypted.
- **Manager:** decoders parse each raw log into fields (`win.system.eventID`, `srcip`, `alert.signature` …); rules then match on those fields. Your custom rules live in `rules/wazuh/local_rules.xml`.
- **Indexer + dashboard:** alerts are indexed and shown under *Security events*. Everything you query in the UI is a field the decoder produced.

## Log sources and why each matters

| Source | Channel / file | Events used | Rules | Enabled by |
|--------|----------------|-------------|-------|-----------|
| Windows Security | `Security` eventchannel (default) | 4624, 4625, 4720, 4732, 4698, 1102 | R03,R04,R11,R12,R13,R15 | audit policy (`enable-logging.ps1`) |
| Sysmon | `Microsoft-Windows-Sysmon/Operational` | 1 (ProcessCreate), 10 (ProcessAccess), 3, 11 | R06,R07,R08,R10,R14 | `windows-agent.conf` + sysmon-lab.xml |
| PowerShell | `Microsoft-Windows-PowerShell/Operational` | 4104 (Script Block) | R09 | `windows-agent.conf` + Script Block Logging |
| Linux auth | `/var/log/auth.log` | sshd Failed/Accepted | R01,R02 | default Ubuntu agent config |
| Suricata | `/var/log/suricata/eve.json` | alert | R05 | `linux-agent.conf` |

## Deploying the centralised agent configs

Centralised configuration (`agent.conf`) is pushed from the manager to an agent **group**, so you configure once and every agent in the group picks it up.

On the **manager**:

```bash
# Windows group
sudo /var/ossec/bin/agent_groups -a -g windows -q
sudo cp config/wazuh/windows-agent.conf /var/ossec/etc/shared/windows/agent.conf
sudo chown wazuh:wazuh /var/ossec/etc/shared/windows/agent.conf

# Linux group
sudo /var/ossec/bin/agent_groups -a -g linux -q
sudo cp config/wazuh/linux-agent.conf /var/ossec/etc/shared/linux/agent.conf
sudo chown wazuh:wazuh /var/ossec/etc/shared/linux/agent.conf

# Assign agents to groups (find IDs with: /var/ossec/bin/agent_control -l or -lc)
sudo /var/ossec/bin/agent_groups -a -i 001 -g windows -q   # Windows endpoint
sudo /var/ossec/bin/agent_groups -a -i 002 -g linux  -q    # Ubuntu server
```

Agents pull the shared config within ~1 minute (or restart the agent service). Confirm on an agent that the merged config arrived: Windows `C:\Program Files (x86)\ossec-agent\shared\merged.mg`; Linux `/var/ossec/etc/shared/merged.mg`.

## Deploying the detection rules

On the **manager**:

```bash
sudo cp rules/wazuh/local_rules.xml        /var/ossec/etc/rules/local_rules.xml
sudo cp rules/wazuh/local_rules_tuning.xml /var/ossec/etc/rules/local_rules_tuning.xml
sudo chown wazuh:wazuh /var/ossec/etc/rules/local_rules*.xml
sudo systemctl restart wazuh-manager
```

The tuning file name sorts after `local_rules.xml`, so the parent detection rules exist before the tuning children reference them.

## Verifying a rule without running the attack

`wazuh-logtest` replays a raw log through the decoders and rules:

```bash
sudo /var/ossec/bin/wazuh-logtest
# paste a raw log line; it prints the decoder, extracted fields and the matched rule id + level
```

Sample logs to paste are in `tests/logtest/`. This is the fastest tuning loop - no need to re-run Kali for every rule tweak.

## Confirming the whole pipeline
1. Agents **Active** in *Agents*.
2. Raw events visible in *Discover* / *Security events* (filter `agent.name`).
3. `rule.groups: lab_detection` returns your custom alerts after a simulation.
4. If an event is visible but no alert fires, use `wazuh-logtest` on that exact event to see which rule (if any) matched, then tune.
