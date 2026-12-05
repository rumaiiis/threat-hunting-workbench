# Getting Started

## Prerequisites

- Python 3.9 or later
- pip package manager

## Installation

```bash
git clone https://github.com/rumaiiis/threat-hunting-workbench.git
cd threat-hunting-workbench
pip install -e .
```

## Demo mode

Generate a demo report with a fully populated synthetic hunt (lateral movement via RDP):

```bash
threat-hunt demo -o demo_report.html
```

## Your first hunt

### 1. Create a hypothesis

```bash
threat-hunt new \
  --hypothesis "Adversary using RDP for lateral movement" \
  --tactic lateral-movement \
  --analyst "Threat Hunter" \
  --techniques T1021.001 T1078.002 \
  --tags rdp credential-reuse priority-high
```

### 2. Generate hunting queries

```bash
# KQL for Microsoft Sentinel
threat-hunt queries --hunt-id 1 --format kql

# SPL for Splunk
threat-hunt queries --hunt-id 1 --format spl

# Query by technique directly
threat-hunt queries --technique T1059.001 --format kql
```

### 3. Collect evidence

```bash
# File evidence (auto-detects type, computes SHA-256)
threat-hunt evidence --hunt-id 1 --file suspicious_rdp_logs.csv --tag rdp-lateral

# Text note
threat-hunt evidence --hunt-id 1 \
  --note "23 RDP sessions from ws-pc-042 to 7 servers in 30 minutes" \
  --tag anomaly
```

### 4. Close the hunt

```bash
threat-hunt close --hunt-id 1 --outcome confirmed --findings 4
```

### 5. Generate report

```bash
threat-hunt report --hunt-id 1 -o hunt_report.html
```

## Hypothesis suggestions

Generate hypotheses from ATT&CK coverage gaps:

```bash
threat-hunt suggest --coverage-file coverage.json
```

Browse all templates:

```bash
threat-hunt templates
threat-hunt templates --tactic credential-access
```

## Hunt playbooks

Run structured investigations with step-by-step guidance:

```bash
threat-hunt playbook --name rdp_lateral_movement
```

Available playbooks: `rdp_lateral_movement`, `credential_dumping`, `c2_beaconing`, `dns_tunneling`, `data_staging_exfil`, `persistence_scheduled_tasks`, `privilege_escalation`, `lolbins`, `powershell_abuse`, `scheduled_task_abuse`

## Docker

```bash
docker build -t threat-hunting-workbench .

# Demo report
docker run --rm -v $(pwd)/output:/app/output threat-hunting-workbench \
  demo -o /app/output/demo.html

# Interactive usage with persistent database
docker run --rm -it -v $(pwd)/data:/app/data threat-hunting-workbench \
  --db /app/data/hunts.db new \
  --hypothesis "Test hypothesis" --tactic discovery
```

## Next steps

- [CLI Reference](cli-reference.md) -- All commands and options
- [Architecture](architecture.md) -- Codebase structure
- [Configuration](configuration.md) -- Database, playbooks, query templates
