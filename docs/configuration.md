# Configuration

## Database

Hunt data is stored in SQLite. Default location: `~/.threat-hunt/hunts.db`

Override with the `--db` flag:

```bash
threat-hunt --db /path/to/custom.db new --hypothesis "Test" --tactic discovery
```

The database is created automatically on first use.

## Hunt playbooks

Playbooks are YAML files in the `playbooks/` directory. Structure:

```yaml
name: rdp_lateral_movement
description: Hunt for lateral movement via RDP
tactic: lateral-movement
techniques:
  - T1021.001
data_sources:
  - Security Event Logs (4624, 4625)
  - RDP Connection Logs
  - Network Flow Data
steps:
  - name: Identify RDP sessions
    description: Query for Type 10 logon events
    query_type: kql
    expected_outcome: List of RDP sessions with source/dest
  - name: Correlate with failed logins
    description: Cross-reference successful RDP with prior brute force
    query_type: kql
    expected_outcome: Failed login clusters preceding RDP success
  # ... more steps
```

### Adding custom playbooks

Create a YAML file following the structure above and place it in the `playbooks/` directory. It will appear in `threat-hunt playbook --name your_playbook`.

## Query templates

### KQL (Microsoft Sentinel)

17+ query templates covering techniques from initial access through exfiltration. Each template is a function that returns a ready-to-run KQL query string with configurable parameters.

### SPL (Splunk)

14+ SPL equivalents. Same technique coverage as KQL, adapted for Splunk syntax and index structure.

### Sigma

Platform-agnostic rule templates that can be converted to any SIEM backend using pySigma.

## Hypothesis templates

30+ pre-built templates organized by ATT&CK tactic. Each template includes:

- Hypothesis statement phrased as a testable claim
- Associated ATT&CK technique IDs
- Suggested data sources for investigation
- Recommended SIEM platform and query type

Browse templates:

```bash
threat-hunt templates
threat-hunt templates --tactic credential-access
```

## Coverage gap input

The `suggest` command accepts ATT&CK coverage data in JSON format:

```json
{
  "techniques": {
    "T1059.001": {"covered": true, "rules": ["PowerShell Encoded Command"]},
    "T1021.001": {"covered": false},
    "T1003.001": {"covered": true, "rules": ["LSASS Access"]}
  }
}
```

Uncovered techniques are matched against hypothesis templates to suggest hunts.

## Environment variables

| Variable | Description | Default |
|----------|-------------|---------|
| `THREAT_HUNT_DB` | Default database path | `~/.threat-hunt/hunts.db` |
| `THREAT_HUNT_LOG_LEVEL` | Logging verbosity | `INFO` |

## Docker

Persist the database across container runs:

```bash
docker run --rm -it \
  -v $(pwd)/data:/app/data \
  -v $(pwd)/output:/app/output \
  threat-hunting-workbench \
    --db /app/data/hunts.db \
    new --hypothesis "RDP lateral movement" --tactic lateral-movement
```
