# Attack playbook

Five attacks, each run **only inside your isolated lab** against machines you own, to generate the telemetry that fires the detection rules. For every run: note the start time (the scripts append it to `attack-log-*.csv`), run the attack, then confirm the alert on the Wazuh dashboard and record the first-alert time. Feed both into `scripts/analyze_alerts.py ttd` to get time-to-detect.

> **Safety / ethics.** Everything here targets lab hosts on an isolated `10.10.10.0/24` network with no route to anything else (see `docs/01-lab-setup.md`). The Kali scripts refuse to run against any IP outside that subnet. Do not point these at machines, accounts, or networks you do not own and have explicit permission to test. Credential-dumping is run through **Atomic Red Team**, an established open-source test harness, rather than a bespoke script, so the offensive side stays limited to well-known, auditable tooling.

| # | Attack | Technique | Harness | Expected rules | Report |
|---|--------|-----------|---------|----------------|--------|
| 1 | SSH / Windows brute force | T1110.001, T1078 | hydra (Kali) | R01-R04 | IR-001 |
| 2 | Credential dumping (LSASS / Mimikatz) | T1003.001 | Atomic Red Team | R06, R07, R08 | IR-002 |
| 3 | PowerShell download + encoded command | T1059.001, T1105, T1027 | lab script | R09, R10 | IR-003 |
| 4 | Persistence (new admin, scheduled task, log clear) | T1136.001, T1098, T1053.005, T1070.001 | lab script | R11-R15 | IR-004 |
| 5 | Port scan | T1046 | nmap (Kali) | R05 | IR-005 |

Run each attack **at least 3 times** so the time-to-detect and false-positive numbers mean something.

---

## Attack 1 - Brute force

From Kali:

```bash
cd simulations/kali
./02-ssh-bruteforce.sh 1 'YourRealLabPassword'          # SSH -> R01, then R02 on success
./03-windows-bruteforce.sh 1 'YourRealLabPassword' smb  # Windows SMB -> R03, then R04 on success
```

Each script generates N wrong passwords then (optionally) the real one last, so you can test both the brute-force rule and the "success after brute force" correlation. See `IR-001` for the full write-up.

---

## Attack 2 - Credential dumping (via Atomic Red Team)

LSASS access, Mimikatz, and the comsvcs MiniDump technique are all covered by Atomic Red Team's **T1003.001** atomics. Using Atomic means you run community-maintained, clearly-scoped tests with built-in cleanup, instead of a hand-rolled dumper.

**Install (on the Windows endpoint, elevated PowerShell), first snapshotting the VM:**

```powershell
# Add an AV exclusion for the lab folder or Defender will quarantine the test tools.
# Do this ONLY on an isolated lab VM you can roll back.
Set-ExecutionPolicy Bypass -Scope Process -Force
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
Import-Module Invoke-AtomicRedTeam
```

**List what's available, then run specific atomics:**

```powershell
Invoke-AtomicTest T1003.001 -ShowDetailsBrief        # see every test and its prerequisites

# Example tests that map to the rules (check prereqs first with -GetPrereqs):
Invoke-AtomicTest T1003.001 -TestNumbers 1 -GetPrereqs   # Dump LSASS with comsvcs.dll  -> R08
Invoke-AtomicTest T1003.001 -TestNumbers 1                #                              -> R06 (handle), R08 (command line)
Invoke-AtomicTest T1003.001 -TestNumbers 2 -GetPrereqs   # Mimikatz (downloads it)      -> R06, R07
Invoke-AtomicTest T1003.001 -TestNumbers 2

# Always clean up afterwards:
Invoke-AtomicTest T1003.001 -TestNumbers 1,2 -Cleanup
```

Record the start time of each `Invoke-AtomicTest` and the expected rule in `testing/attack-log.csv`, e.g.:

```
T06-run1,Credential dumping comsvcs,T1003.001,100130;100132,2026-12-01T11:00:00Z,win10-endpoint,ART T1003.001 test 1
```

> Atomic test numbers change as the project updates. Always run `-ShowDetailsBrief` first and map the test you ran to the rule it should trigger. If a test does not fire a rule, that is a finding - check Sysmon Event 10 is being recorded (`config/sysmon/sysmon-lab.xml`) and the GrantedAccess mask in R06.

See `IR-002` for the investigation write-up.

---

## Attack 3 - PowerShell download + encoded command

On Kali, serve the harmless marker payload:

```bash
cd simulations/kali && ./serve-payload.sh    # hosts simulations/payloads/hello.ps1 (benign)
```

On the Windows endpoint:

```powershell
cd simulations\windows
.\05-powershell-download.ps1 -KaliIp 10.10.10.40 -Run 1
```

The script runs a classic download cradle that fetches `hello.ps1` (which only writes a marker file) and an encoded-command variant. The point is the *pattern* - R09 catches the cradle in the de-obfuscated script block, R10 catches the `-EncodedCommand`. See `IR-003`.

---

## Attack 4 - Persistence

On the Windows endpoint, elevated:

```powershell
cd simulations\windows
.\06-persistence.ps1 -Run 1            # creates a local admin, a scheduled task, then clears the Security log
.\06-persistence.ps1 -Run 1 -Cleanup   # removes the user and task afterwards
```

Every action is a standard administrative command (`net user`, `net localgroup`, `schtasks`, `wevtutil cl`); nothing malicious runs. They generate 4720 (R11), 4732 (R12), 4698 + schtasks Sysmon event (R13/R14) and 1102 (R15). See `IR-004`.

---

## Attack 5 - Port scan

From Kali:

```bash
cd simulations/kali && ./01-portscan.sh 1
```

A full TCP SYN scan plus service detection against the Ubuntu server, where Suricata is watching. Expect R05 (rule 100120). See `IR-005`.
