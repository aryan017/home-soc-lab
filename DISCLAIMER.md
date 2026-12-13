# Responsible use

This repository is for **defensive security education** - learning to detect attacks by running them against your own isolated lab.

- Use the attack simulations **only** on systems you own or are explicitly authorised to test, on a network isolated from any production or third-party environment. The Kali scripts refuse targets outside the lab subnet `10.10.10.0/24` as a safeguard, not a guarantee - you are responsible for your lab's isolation.
- The included payload (`simulations/payloads/hello.ps1`) is harmless by design; credential-access testing is delegated to [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), which you install and run yourself under its own terms.
- Running security-testing tools against systems without authorisation is illegal in most jurisdictions. Don't.
- No warranty. The detection rules are a learning baseline, not a production ruleset - validate and tune before relying on them anywhere real.
