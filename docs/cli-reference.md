# CLI Reference

All commands use the `threat-hunt` entry point.

## Global flags

| Flag | Description | Default |
|------|-------------|---------|
| `--db` | SQLite database path | `~/.threat-hunt/hunts.db` |

## Commands

### `new`

Create a new hunt with a hypothesis.

```bash
threat-hunt new [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--hypothesis` | Hunt hypothesis statement | Required |
| `--tactic` | ATT&CK tactic | Required |
| `--analyst` | Analyst name | None |
| `--techniques` | ATT&CK technique IDs (space-separated) | None |
| `--tags` | Tags (space-separated) | None |

### `list`

List hunts.

```bash
threat-hunt list [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--status` | Filter by status (`active`, `closed`, `all`) | `all` |

### `evidence`

Add evidence to a hunt.

```bash
threat-hunt evidence [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--hunt-id` | Hunt ID | Required |
| `--file` | Evidence file path | None |
| `--note` | Text note | None |
| `--tag` | Evidence tag | None |

One of `--file` or `--note` is required.

### `queries`

Generate hunting queries.

```bash
threat-hunt queries [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--hunt-id` | Generate queries for a specific hunt | None |
| `--technique` | Generate queries for a specific technique | None |
| `--format` | Output format (`kql`, `spl`, `sigma`) | `kql` |

One of `--hunt-id` or `--technique` is required.

### `close`

Close a hunt with outcome.

```bash
threat-hunt close [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--hunt-id` | Hunt ID | Required |
| `--outcome` | Hunt outcome (`confirmed`, `refuted`, `inconclusive`) | Required |
| `--findings` | Number of findings | 0 |

### `report`

Generate an HTML hunt report.

```bash
threat-hunt report [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--hunt-id` | Hunt ID | Required |
| `-o`, `--output` | Output HTML report path | `hunt_report.html` |

### `demo`

Generate a demo report with synthetic hunt data.

```bash
threat-hunt demo [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `-o`, `--output` | Output HTML report path | `demo_report.html` |

### `suggest`

Suggest hunt hypotheses from coverage gaps.

```bash
threat-hunt suggest [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--coverage-file` | ATT&CK coverage JSON file | Required |

### `templates`

List available hypothesis templates.

```bash
threat-hunt templates [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--tactic` | Filter by ATT&CK tactic | All |

### `playbook`

Run a structured hunt playbook.

```bash
threat-hunt playbook [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `--name` | Playbook name | Required |

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Error |
