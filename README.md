# Wazuh Rules-as-Code (RaC) & Automated C2 Active Response

**Author:** Harshit Singh (`230BTCSE216`) — Sushant University

## Repository Structure
- `rules/local_rules.xml` — Custom Sysmon detection rules (`100001` MITRE `T1033`, `100002` MITRE `T1059.001`)
- `active-response/c2_responder.py` — Automated PID extraction and remote Windows process termination over SSH
- `evidence/` — Captured active response and alert proof logs
- `.github/workflows/rac_validate.yml` — Automated CI pipeline validating XML syntax, rule ID ranges, and Python syntax
