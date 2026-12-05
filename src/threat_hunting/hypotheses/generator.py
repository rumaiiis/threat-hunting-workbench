"""Generate hunt hypotheses from ATT&CK coverage gaps."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from threat_hunting.hypotheses.templates import (
    HYPOTHESIS_TEMPLATES,
    HypothesisTemplate,
    get_template_by_technique,
)


def load_coverage(coverage_path: str) -> dict[str, Any]:
    """Load coverage data from JSON file.

    Expected format:
    {
        "techniques": {
            "T1059.001": {"covered": true, "rules": 2},
            "T1003.001": {"covered": false, "rules": 0}
        }
    }
    """
    path = Path(coverage_path)
    if not path.exists():
        return {"techniques": {}}
    with open(path) as f:
        return json.load(f)


def identify_gaps(coverage: dict[str, Any]) -> list[str]:
    """Find technique IDs that lack detection coverage."""
    techniques = coverage.get("techniques", {})
    return [
        tid for tid, info in techniques.items()
        if not info.get("covered", False)
    ]


def suggest_hypotheses(
    coverage_path: str | None = None,
    gap_techniques: list[str] | None = None,
    max_results: int = 10,
) -> list[HypothesisTemplate]:
    """Suggest hunt hypotheses based on coverage gaps.

    If coverage_path is provided, reads gaps from the file.
    If gap_techniques is provided directly, uses those technique IDs.
    Falls back to returning all templates sorted by tactic priority.
    """
    if coverage_path:
        coverage = load_coverage(coverage_path)
        gaps = identify_gaps(coverage)
    elif gap_techniques:
        gaps = gap_techniques
    else:
        return HYPOTHESIS_TEMPLATES[:max_results]

    suggestions: list[HypothesisTemplate] = []
    for tid in gaps:
        template = get_template_by_technique(tid)
        if template:
            suggestions.append(template)

    if len(suggestions) < max_results:
        existing_ids = {s.technique_id for s in suggestions}
        for t in HYPOTHESIS_TEMPLATES:
            if t.technique_id not in existing_ids:
                suggestions.append(t)
            if len(suggestions) >= max_results:
                break

    return suggestions[:max_results]


def generate_hypothesis_report(suggestions: list[HypothesisTemplate]) -> str:
    """Format hypothesis suggestions as readable text."""
    lines = ["Suggested Hunt Hypotheses", "=" * 40, ""]
    for i, s in enumerate(suggestions, 1):
        lines.append(f"{i}. [{s.technique_id}] {s.technique_name}")
        lines.append(f"   Tactic: {s.tactic}")
        lines.append(f"   Hypothesis: {s.hypothesis}")
        lines.append(f"   Data Sources: {', '.join(s.data_sources)}")
        lines.append("")
    return "\n".join(lines)
