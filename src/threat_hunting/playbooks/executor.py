"""Execute hunt playbook steps and generate queries."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from threat_hunting.models import HuntPlaybook
from threat_hunting.queries.kql import get_kql_by_technique, format_kql_query
from threat_hunting.queries.spl import get_spl_by_technique, format_spl_query


@dataclass
class StepResult:
    step_index: int
    action: str
    description: str
    status: str = "pending"
    output: str = ""
    queries_generated: list[str] = field(default_factory=list)


def execute_playbook(playbook: HuntPlaybook, query_format: str = "kql") -> list[StepResult]:
    """Execute a hunt playbook, generating queries for each step.

    This runs in planning mode -- generates the queries and investigation
    steps without executing them against a live SIEM. Analysts use the
    output to run queries manually or feed them into their SIEM.
    """
    results = []

    for i, step in enumerate(playbook.hunt_steps):
        action = step.get("action", "investigate")
        description = step.get("description", f"Step {i + 1}")

        result = StepResult(
            step_index=i,
            action=action,
            description=description,
            status="generated",
        )

        if action == "query":
            queries = _generate_queries(playbook.technique_id, query_format)
            result.queries_generated = queries
            result.output = f"Generated {len(queries)} queries for {playbook.technique_id}"
        elif action == "investigate":
            result.output = f"Manual investigation step: {description}"
        elif action == "correlate":
            result.output = f"Correlation step: {description}"
        elif action == "collect":
            result.output = f"Evidence collection step: {description}"
        else:
            result.output = f"Custom action: {action} - {description}"

        results.append(result)

    if not playbook.hunt_steps:
        queries = _generate_queries(playbook.technique_id, query_format)
        results.append(StepResult(
            step_index=0,
            action="query",
            description=f"Auto-generated queries for {playbook.technique_name}",
            status="generated",
            queries_generated=queries,
            output=f"Generated {len(queries)} queries",
        ))

    return results


def _generate_queries(technique_id: str, fmt: str) -> list[str]:
    """Generate formatted queries for a technique."""
    if fmt == "kql":
        templates = get_kql_by_technique(technique_id)
        return [format_kql_query(t) for t in templates]
    elif fmt == "spl":
        templates = get_spl_by_technique(technique_id)
        return [format_spl_query(t) for t in templates]
    return []


def get_all_queries_for_hunt(technique_ids: list[str], fmt: str = "kql") -> dict[str, list[str]]:
    """Get all queries for a list of technique IDs."""
    result: dict[str, list[str]] = {}
    for tid in technique_ids:
        queries = _generate_queries(tid, fmt)
        if queries:
            result[tid] = queries
    return result
