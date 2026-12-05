# Threat Hunting Workbench

[![CI](https://github.com/rumaiiis/threat-hunting-workbench/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/threat-hunting-workbench/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
[![Docker](https://img.shields.io/badge/docker-ready-blue?style=flat-square)](https://hub.docker.com/r/rumaiiis/threat-hunting-workbench)
[![Docs](https://img.shields.io/badge/docs-mkdocs-blue?style=flat-square)](https://rumaiiis.github.io/threat-hunting-workbench)
[![CodeQL](https://github.com/rumaiiis/threat-hunting-workbench/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/threat-hunting-workbench/actions/workflows/codeql.yml)

Structured threat hunting management tool. Track hypotheses, collect evidence, run hunt playbooks mapped to MITRE ATT&CK, generate KQL and SPL queries, and produce professional hunt outcome reports.

<p align="center">
  <img src="assets/demo.svg" alt="Demo" width="800" />
</p>

## Why this exists

Threat hunting is often ad-hoc -- analysts run queries, find things, and document results in spreadsheets or wikis. This tool brings structure to the process: define hypotheses, map them to ATT&CK techniques, generate ready-to-run queries for Sentinel or Splunk, collect evidence with tags and timelines, record findings with severity ratings, and produce shareable HTML reports when the hunt closes.

## Key features

- **30+ hypothesis templates** mapped to MITRE ATT&CK tactics covering initial access through impact
- **KQL query library** with 17+ ready-to-run Microsoft Sentinel hunting queries
- **SPL query library** with 14+ Splunk hunting queries covering the same techniques
- **Sigma rule templates** for platform-agnostic detection logic
- **10 hunt playbooks** (YAML) with step-by-step investigation procedures
- **SQLite persistence** for tracking hunts, evidence, hypotheses, and findings across sessions
- **Evidence collection** with file hashing, type detection, tagging, and chronological timelines
- **HTML report generator** with dark-themed styling, SVG charts, and print-friendly layout
- **Demo mode** with a fully populated synthetic hunt (lateral movement via RDP)
- **CLI interface** for all operations -- scriptable and pipeline-friendly

## Quick start

```bash
git clone https://github.com/rumaiiis/threat-hunting-workbench.git
cd threat-hunting-workbench
pip install -e .
```

## Usage

### Start a new hunt

```bash
threat-hunt new \
  --hypothesis "Adversary using RDP for lateral movement" \
  --tactic lateral-movement \
  --analyst "Threat Hunter" \
  --techniques T1021.001 T1078.002 \
  --tags rdp credential-reuse priority-high
```

### List active hunts

```bash
threat-hunt list
threat-hunt list --status active
```

### Add evidence

```bash
# File evidence (auto-detects type, computes SHA-256)
threat-hunt evidence --hunt-id 1 --file suspicious_rdp_logs.csv --tag rdp-lateral

# Text note
threat-hunt evidence --hunt-id 1 --note "23 RDP sessions from ws-pc-042 to 7 servers in 30 minutes" --tag anomaly
```

### Generate hunting queries

```bash
# KQL for Microsoft Sentinel
threat-hunt queries --hunt-id 1 --format kql

# SPL for Splunk
threat-hunt queries --hunt-id 1 --format spl

# Query by technique (no hunt needed)
threat-hunt queries --technique T1059.001 --format kql
```

### Close a hunt

```bash
threat-hunt close --hunt-id 1 --outcome confirmed --findings 4
```

### Generate report

```bash
threat-hunt report --hunt-id 1 -o hunt_report.html
```

### Demo mode

```bash
# Generate a demo report with synthetic lateral movement hunt
threat-hunt demo -o demo_report.html
```

### Suggest hypotheses

```bash
# Suggest from coverage gaps
threat-hunt suggest --coverage-file coverage.json

# List all hypothesis templates
threat-hunt templates

# Filter by tactic
threat-hunt templates --tactic credential-access
```

## Hypothesis templates

30+ pre-built templates covering 10 ATT&CK tactics:

| Tactic | Templates | Key Techniques |
|--------|-----------|----------------|
| Initial Access | 2 | T1566.001 Phishing Attachment, T1566.002 Spearphishing Link |
| Execution | 3 | T1059.001 PowerShell, T1059.003 CMD, T1047 WMI |
| Persistence | 3 | T1053.005 Scheduled Task, T1547.001 Run Keys, T1543.003 Service |
| Privilege Escalation | 2 | T1548.002 UAC Bypass, T1055.001 DLL Injection |
| Defense Evasion | 3 | T1562.001 Disable Tools, T1070.001 Log Clearing, T1036.005 Masquerading |
| Credential Access | 2 | T1003.001 LSASS Memory, T1558.003 Kerberoasting |
| Discovery | 2 | T1087.002 Domain Accounts, T1018 Remote Systems |
| Lateral Movement | 3 | T1021.001 RDP, T1021.002 SMB, T1021.006 WinRM |
| Command and Control | 3 | T1071.004 DNS, T1573.001 Encrypted Channel, T1571 Non-Standard Port |
| Exfiltration | 1 | T1048.003 Unencrypted Protocol |
| Impact | 2 | T1486 Ransomware, T1490 Inhibit Recovery |
| Collection | 1 | T1560.001 Archive via Utility |

## Hunt playbooks

| Playbook | Tactic | Technique | Steps |
|----------|--------|-----------|-------|
| `rdp_lateral_movement.yml` | Lateral Movement | T1021.001 | 6 |
| `credential_dumping.yml` | Credential Access | T1003.001 | 6 |
| `c2_beaconing.yml` | Command and Control | T1573.001 | 6 |
| `dns_tunneling.yml` | Command and Control | T1071.004 | 5 |
| `data_staging_exfil.yml` | Exfiltration | T1048.003 | 6 |
| `persistence_scheduled_tasks.yml` | Persistence | T1053.005 | 5 |
| `privilege_escalation.yml` | Privilege Escalation | T1548.002 | 5 |
| `lolbins.yml` | Defense Evasion | T1218.005 | 6 |
| `powershell_abuse.yml` | Execution | T1059.001 | 6 |
| `scheduled_task_abuse.yml` | Execution | T1053.005 | 5 |

## Sample output

```
$ threat-hunt new --hypothesis "RDP lateral movement" --tactic lateral-movement --techniques T1021.001

Hunt created: ID=1
  Hypothesis: RDP lateral movement
  Tactic: lateral-movement
  Status: active

$ threat-hunt queries --technique T1059.001 --format kql

// Encoded PowerShell Commands
// Technique: T1059.001 | Tactic: execution
// Detect PowerShell execution with encoded commands indicating potential obfuscation

SecurityEvent
| where EventID == 4688
| where NewProcessName endswith "powershell.exe" or NewProcessName endswith "pwsh.exe"
| where CommandLine has_any ("-enc", "-EncodedCommand", "-ec")
| project TimeGenerated, Computer, Account, CommandLine
| order by TimeGenerated desc

$ threat-hunt demo -o demo_report.html

Demo report generated: demo_report.html
```

## Docker

```bash
docker build -t threat-hunting-workbench .

# Run demo
docker run --rm -v $(pwd)/output:/app/output threat-hunting-workbench demo -o /app/output/demo.html

# Interactive usage
docker run --rm -it -v $(pwd)/data:/app/data threat-hunting-workbench --db /app/data/hunts.db new \
  --hypothesis "Test hypothesis" --tactic discovery
```

## Tests

```bash
# Run full test suite
make test

# Run with coverage
make coverage

# Run specific test file
python3 -m pytest tests/test_queries.py -v
```

## Related projects

- [detection-as-code](https://github.com/rumaiiis/detection-as-code) -- CI/CD pipeline for detection rules
- [attack-simulation-framework](https://github.com/rumaiiis/attack-simulation-framework) -- Adversary emulation for validation
- [sentinel-coverage-dashboard](https://github.com/rumaiiis/sentinel-coverage-dashboard) -- ATT&CK coverage gap analysis
- [sigma-rule-generator](https://github.com/rumaiiis/sigma-rule-generator) -- Generate Sigma rules from hunt findings

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
