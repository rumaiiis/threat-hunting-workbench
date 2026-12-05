# Threat Hunting Workbench

Structured threat hunting management tool. Track hypotheses, collect evidence, run hunt playbooks mapped to MITRE ATT&CK, generate KQL and SPL queries, and produce professional hunt outcome reports.

## Overview

Threat hunting is often ad-hoc -- analysts run queries, find things, and document results in spreadsheets. This tool brings structure: define hypotheses mapped to ATT&CK, generate ready-to-run queries for Sentinel or Splunk, collect evidence with tags and timelines, record findings, and produce shareable HTML reports.

## Key features

- **30+ hypothesis templates** mapped to ATT&CK tactics
- **KQL query library** with 17+ Microsoft Sentinel hunting queries
- **SPL query library** with 14+ Splunk hunting queries
- **Sigma rule templates** for platform-agnostic detection
- **10 hunt playbooks** with step-by-step investigation procedures
- **SQLite persistence** for tracking hunts across sessions
- **Evidence collection** with file hashing, type detection, and tagging
- **HTML report generator** with dark-themed styling and SVG charts

## Hunt workflow

```
1. Create hypothesis  -->  Mapped to ATT&CK tactic + techniques
2. Generate queries    -->  KQL / SPL / Sigma output
3. Collect evidence    -->  Files, notes, tagged and timestamped
4. Record findings     -->  Severity-rated, linked to evidence
5. Close hunt          -->  Outcome (confirmed/refuted/inconclusive)
6. Generate report     -->  HTML report with full hunt timeline
```

## Hypothesis templates

30+ templates covering 10+ ATT&CK tactics:

| Tactic | Templates | Key Techniques |
|--------|-----------|----------------|
| Initial Access | 2 | T1566 Phishing |
| Execution | 3 | T1059 PowerShell/CMD, T1047 WMI |
| Persistence | 3 | T1053 Scheduled Tasks, T1547 Run Keys |
| Credential Access | 2 | T1003 LSASS, T1558 Kerberoasting |
| Lateral Movement | 3 | T1021 RDP/SMB/WinRM |
| Command and Control | 3 | T1071 DNS, T1573 Encrypted Channel |

## Quick links

- [Getting Started](getting-started.md) -- Installation, demo, first hunt
- [CLI Reference](cli-reference.md) -- All commands and flags
- [Architecture](architecture.md) -- Project structure and modules
- [Configuration](configuration.md) -- Database, playbooks, query customization
