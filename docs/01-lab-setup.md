# 01 - Lab setup

Build order: **SIEM first**, then the agents, then Kali last. Budget 3-4 hours for a first build.

## 1. Hardware / hypervisor
- A host with **16 GB RAM** (32 GB comfortable) and ~150 GB free disk.
- Any hypervisor: VirtualBox, VMware Workstation/Player, Proxmox, or Hyper-V.
- Create one **internal / host-only network** named `lab-net` so the VMs can talk to each other but **not** to your home LAN or the internet (except where you deliberately allow it for package installs). This isolation is non-negotiable - you are running attack tools.

| VM | OS | vCPU | RAM | Disk | IP |
|----|----|------|-----|------|----|
| SIEM | Ubuntu Server 22.04 LTS | 2-4 | 4-8 GB | 50 GB | 10.10.10.10 |
| Windows endpoint | Windows 10 or 11 | 2 | 4 GB | 40 GB | 10.10.10.20 |
| Ubuntu server | Ubuntu Server 22.04 | 1-2 | 2 GB | 20 GB | 10.10.10.30 |
| Kali | Kali Linux | 2 | 4 GB | 30 GB | 10.10.10.40 |

Set static IPs on each VM (netplan on Ubuntu, Settings > Network on Windows). Verify every VM can ping 10.10.10.10 before going further.

> **Tip:** take a VM snapshot of each machine in a clean state. You'll want to roll back the Windows endpoint after credential-dumping tests.

## 2. SIEM - Wazuh (all-in-one)
Wazuh ships a single installation-assistant script that installs the indexer, server and dashboard on one host. On the SIEM VM:

```bash
sudo apt update && sudo apt -y upgrade
# Pin the version you are installing so the download and run match.
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a -i
```

- `-a` installs all components on this host; `-i` ignores the hardware check for a small lab VM.
- Do **not** interrupt it. When it finishes it prints the dashboard URL (`https://10.10.10.10`) and an auto-generated `admin` password. Save that password:

```bash
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt | grep -A2 "admin'"
```

Log in to `https://10.10.10.10` (accept the self-signed cert).

> Using the Wazuh 5.0 preview instead? The assistant and URLs differ; follow the 5.0 install guide. The detection rules here are written for the 4.x ruleset field names - re-test them with `wazuh-logtest` on 5.0 before relying on them.

### Alternative SIEMs
This project is written for Wazuh, but the Sigma rules in `rules/sigma/` convert to **Splunk** (`sigma convert -t splunk`) or **Elastic** with [sigma-cli](https://github.com/SigmaHQ/sigma-cli). If you prefer Splunk Free or Elastic, use the Sigma files as your source of truth and skip the Wazuh XML.

## 3. Windows endpoint
1. Install the **Wazuh agent** (MSI from the Wazuh dashboard: *Agents > Deploy new agent*; set manager `10.10.10.10`).
2. Copy `config/sysmon/sysmon-lab.xml` and `config/windows/enable-logging.ps1` to the VM, plus `Sysmon64.exe` from [Sysinternals](https://learn.microsoft.com/sysinternals/downloads/sysmon).
3. From an **elevated** PowerShell:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\enable-logging.ps1 -SysmonConfig .\sysmon-lab.xml
   ```
   This enables audit policy, PowerShell Script Block Logging, installs Sysmon, grows the logs, and opens RDP/SMB to the lab subnet only.
4. On the **manager**, create the `windows` agent group and deploy `config/wazuh/windows-agent.conf` (see `docs/02-log-sources-and-pipeline.md`).

## 4. Ubuntu server (victim + IDS)
1. Install the **Wazuh agent** (manager `10.10.10.10`):
   ```bash
   curl -sO https://packages.wazuh.com/4.14/wazuh-agent-install.sh   # or follow the dashboard "Deploy new agent" apt steps
   ```
2. Enable SSH password auth for the brute-force test (lab only!): in `/etc/ssh/sshd_config` set `PasswordAuthentication yes`, create a test user `sudo adduser labadmin`, `sudo systemctl restart ssh`.
3. Install **Suricata**:
   ```bash
   sudo apt -y install suricata
   sudo suricata-update                      # pull the ET Open ruleset
   sudo cp config/suricata/local.rules /etc/suricata/rules/
   ```
   Add the rule file and set your HOME_NET in `/etc/suricata/suricata.yaml`:
   ```yaml
   vars:
     address-groups:
       HOME_NET: "[10.10.10.0/24]"
   rule-files:
     - suricata.rules
     - local.rules
   ```
   Point Suricata at the right interface (`af-packet: - interface: ens33`), then:
   ```bash
   sudo suricata -T -c /etc/suricata/suricata.yaml    # validate config + rules
   sudo systemctl enable --now suricata
   ```
4. Deploy `config/wazuh/linux-agent.conf` to the `linux` agent group so Wazuh ingests `eve.json`.

## 5. Kali attacker
1. Install Kali from the official image. Set IP `10.10.10.40`.
2. Tools used: `nmap`, `hydra` (`sudo apt install nmap hydra`), optionally `netexec`/`nxc`.
3. Copy the `simulations/` folder across and `chmod +x simulations/kali/*.sh`.
4. Credential-dumping tests run on the **Windows** VM via Atomic Red Team (see `simulations/ATTACK-PLAYBOOK.md`), not from Kali.

## 6. Confirm end to end
- Dashboard > *Agents* shows all three agents **Active**.
- Generate a test event: on Windows, `Get-Process` in an elevated PowerShell, or a wrong `su` on Ubuntu, and confirm it appears under *Security events* within a minute.
- Then move on to `docs/02-log-sources-and-pipeline.md`.

## Safety recap
- Lab network has no route to anything you don't own.
- Kali scripts refuse targets outside `10.10.10.0/24`.
- Snapshot before the credential-dumping and persistence tests; roll back after.
- Never reuse real passwords on lab accounts.
