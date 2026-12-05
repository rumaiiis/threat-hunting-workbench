"""Load hunt playbooks from YAML files."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from threat_hunting.models import HuntPlaybook


def load_playbook(path: str | Path) -> HuntPlaybook:
    """Load a single hunt playbook from a YAML file."""
    path = Path(path)
    with open(path) as f:
        data = yaml.safe_load(f)

    return HuntPlaybook(
        name=data.get("name", path.stem),
        description=data.get("description", ""),
        tactic=data.get("tactic", ""),
        technique_id=data.get("technique_id", ""),
        technique_name=data.get("technique_name", ""),
        hypothesis_template=data.get("hypothesis_template", ""),
        data_sources=data.get("data_sources", []),
        hunt_steps=data.get("hunt_steps", []),
        queries=data.get("queries", {}),
        indicators=data.get("indicators", []),
        references=data.get("references", []),
    )


def load_playbooks(directory: str | Path) -> list[HuntPlaybook]:
    """Load all playbooks from a directory."""
    directory = Path(directory)
    playbooks = []
    if not directory.exists():
        return playbooks

    for path in sorted(directory.glob("*.yml")):
        try:
            playbooks.append(load_playbook(path))
        except (yaml.YAMLError, KeyError):
            continue

    return playbooks


def validate_playbook(data: dict[str, Any]) -> list[str]:
    """Validate playbook YAML structure, return list of errors."""
    errors = []
    required = ["name", "description", "tactic", "technique_id"]
    for field in required:
        if field not in data:
            errors.append(f"Missing required field: {field}")

    if "hunt_steps" in data:
        for i, step in enumerate(data["hunt_steps"]):
            if not isinstance(step, dict):
                errors.append(f"Hunt step {i} must be a mapping")
            elif "action" not in step:
                errors.append(f"Hunt step {i} missing 'action' field")

    return errors
