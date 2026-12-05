# Architecture

## Project structure

```
src/threat_hunting/
  cli.py              CLI entry point
  workbench.py        Main hunt management engine
  models.py           Hunt, Hypothesis, Evidence, Finding data models
  database.py         SQLite persistence for hunts
  hypotheses/
    generator.py      Generate hypotheses from ATT&CK coverage gaps
    templates.py      30+ pre-built hypothesis templates per tactic
  playbooks/
    loader.py         Load hunt playbooks from YAML
    executor.py       Execute hunt steps (query generation)
  queries/
    kql.py            17+ KQL query templates for Sentinel
    spl.py            14+ SPL query templates for Splunk
    sigma.py          Sigma-based query generation
  evidence/
    collector.py      Evidence collection and tagging
    timeline.py       Evidence timeline builder
  reporter.py         HTML hunt report generator
  demo.py             Demo mode with synthetic hunt data
```

## Module responsibilities

### workbench.py

Central management engine. Handles:

- Creating, listing, updating, closing hunts
- Linking hypotheses to ATT&CK techniques
- Managing hunt state transitions (active -> closed)
- Coordinating evidence and findings

### database.py

SQLite persistence layer. Stores:

- Hunts (id, hypothesis, tactic, techniques, status, analyst, dates, tags)
- Evidence (id, hunt_id, type, path, hash, tag, timestamp, notes)
- Findings (id, hunt_id, severity, description, evidence_ids)

Database file defaults to `~/.threat-hunt/hunts.db` but is configurable via `--db` flag.

### hypotheses/

**templates.py** -- 30+ pre-built hypothesis templates organized by ATT&CK tactic. Each template includes:

- Hypothesis statement
- Associated ATT&CK technique IDs
- Suggested data sources
- Recommended query types

**generator.py** -- Takes a coverage gap file (ATT&CK Navigator JSON or custom format) and suggests hypotheses for uncovered techniques.

### queries/

**kql.py** -- Microsoft Sentinel KQL query templates. Each query includes:

- Comment header with technique ID and tactic
- Description of what the query detects
- Ready-to-run KQL with configurable time ranges
- Result columns for investigation

**spl.py** -- Splunk SPL equivalents of the KQL queries.

**sigma.py** -- Platform-agnostic Sigma rule templates that can be converted to any backend.

### playbooks/

**loader.py** -- Parses YAML playbook definitions with:

- Investigation steps (ordered)
- Required data sources per step
- Expected outcomes
- Decision points

**executor.py** -- Walks through playbook steps, generating relevant queries for each step.

### evidence/

**collector.py** -- Handles evidence ingestion:

- File evidence: computes SHA-256, detects file type, copies to evidence store
- Note evidence: timestamps and tags text observations
- All evidence linked to a hunt ID

**timeline.py** -- Builds chronological timeline from all evidence items in a hunt.

### reporter.py

Generates self-contained HTML reports with:

- Hunt summary (hypothesis, tactic, techniques, timeline)
- Evidence timeline with tags
- Findings with severity ratings
- Query log
- Outcome and recommendations

## Data flow

```
Hypothesis Template / User Input
       |
       v
  workbench.py  -->  database.py (SQLite)
       |
       v
  queries/*.py  -->  KQL / SPL / Sigma output
       |
       v
  evidence/collector.py  -->  Tagged evidence store
       |
       v
  reporter.py  -->  HTML Hunt Report
```
