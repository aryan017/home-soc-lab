# IR-005 - Network service discovery (port scan)

| | |
|---|---|
| **Incident ID** | IR-005 |
| **Date detected** | 2026-12-01 (lab simulation) |
| **Analyst** | &lt;your name&gt; |
| **Severity** | Medium |
| **Status** | Closed - simulated |
| **ATT&CK** | T1046 Network Service Discovery |
| **Rules** | R05 (100120) |

## 1. Executive summary
The Ubuntu server was scanned across all TCP ports from `10.10.10.40` (lab Kali), followed by service/version detection. Suricata, monitoring the server's traffic, fired the custom `LAB SCAN` signature and Wazuh raised a medium-severity alert. Reconnaissance like this often precedes a targeted attack, so it is worth detecting and correlating with any follow-on activity from the same source.

## 2. Timeline (UTC)
| Time | Event | Source | Rule |
|------|-------|--------|------|
| 14:00:00 | SYN scan of 65535 TCP ports begins from 10.10.10.40 | Suricata | - |
| 14:00:04 | 50+ SYN packets in 10 s - **port scan signature** | Suricata sid 9000001 -> Wazuh | R05 (100120) |
| 14:00:40 | Service detection (-sV) triggers NSE User-Agent signature | Suricata sid 9000003 | R05 (100120) |

*Time-to-detect: a few seconds once the SYN threshold is crossed.*

## 3. Indicators of compromise
| Type | Value | Notes |
|------|-------|-------|
| Source IP | 10.10.10.40 | Scanner |
| Signature | LAB SCAN Possible TCP SYN port scan (sid 9000001) | Custom Suricata rule |
| Signature | LAB SCAN Nmap Scripting Engine User-Agent (sid 9000003) | Service detection |
| Pattern | 50+ SYN to many ports from one source in 10 s | Fast scan |

## 4. Evidence
- Wazuh alert 100120 with `data.alert.signature` (screenshots).
- Suricata: `jq 'select(.event_type=="alert")' /var/log/suricata/eve.json | tail`.
- nmap output saved by `01-portscan.sh` (`scan-*.txt`) for cross-reference.
- Start time in `testing/attack-log.csv` (test T05).

## 5. Root cause
Reconnaissance from a host on the (lab) network. Not an attack in itself, but a strong pre-attack signal, especially from an unexpected internal source.

## 6. Impact
Information disclosure: the attacker enumerated open ports and service versions, which they would use to pick an exploit.

## 7. Containment & remediation
1. Identify and verify the scanning host; if unauthorised, isolate it.
2. Correlate the source IP with any later auth attempts (ties to IR-001).
3. Reduce the attack surface: close unneeded ports, firewall internal segments.
4. Whitelist approved scanners (vuln management) so they don't create noise - tuning T07.

## 8. Detection gaps / tuning
- Threshold-based scan detection misses slow scans (one port every few minutes). For those, rely on endpoint/auth detections downstream.
- Approved vulnerability scanners will trip R05; suppress their source IPs (tuning T07) rather than lowering the threshold.

## 9. Lessons learned
A simple threshold rule in Suricata plus one Wazuh rule gives early warning of reconnaissance. Its real value is as the first entry in a kill-chain timeline when the same source later shows up in auth logs.
