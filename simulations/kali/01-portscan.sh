#!/usr/bin/env bash
# Attack 5 - Network service discovery (T1046)
# Target: Ubuntu server (Suricata sniffs its interface)  -> expected Wazuh rule 100120 (R05)
#
# Usage: ./01-portscan.sh <run-number>      e.g. ./01-portscan.sh 1
set -euo pipefail
source "$(dirname "$0")/lab.env"
RUN="${1:-1}"
TARGET="${2:-$UBUNTU_IP}"
guard_target "$TARGET"
command -v nmap >/dev/null || { echo "nmap not installed: sudo apt install nmap"; exit 1; }

echo "[*] Run $RUN: SYN scan of all TCP ports on $TARGET"
log_attack "T05-run${RUN}" "Port scan" "T1046" "100120" "ubuntu-srv" "nmap -sS -p- -T4"
sudo nmap -sS -p- -T4 --reason -oN "scan-${TARGET}-run${RUN}.txt" "$TARGET"

echo "[*] Service/version detection on the open ports (adds NSE User-Agent traffic)"
sudo nmap -sV -sC -T4 -oN "scan-${TARGET}-svc-run${RUN}.txt" "$TARGET"

echo "[+] Done. Check the Wazuh dashboard for rule.id:100120 and note the time of the first alert."
