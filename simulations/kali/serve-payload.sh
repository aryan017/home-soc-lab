#!/usr/bin/env bash
# Hosts the harmless "payload" for Attack 3 (PowerShell download cradle) on Kali.
# The Windows script 05-powershell-download.ps1 pulls hello.ps1 from here.
#
# Usage: ./serve-payload.sh      (Ctrl+C to stop)
set -euo pipefail
source "$(dirname "$0")/lab.env"
cd "$(dirname "$0")/../payloads"
echo "[*] Serving $(pwd) on http://${KALI_IP}:8000/  (hello.ps1)"
echo "    Every request is printed below - that's your web-server evidence for IR-003."
python3 -m http.server 8000 --bind "$KALI_IP"
