"""Main hunt management engine."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from threat_hunting.database import HuntDatabase
from threat_hunting.evidence.collector import collect_file_evidence, collect_note
from threat_hunting.models import (
    Evidence,
    EvidenceType,
    Finding,
    FindingSeverity,
    Hunt,
    HuntOutcome,
    HuntStatus,
    Hypothesis,
)
from threat_hunting.playbooks.executor import execute_playbook, get_all_queries_for_hunt
from threat_hunting.playbooks.loader import load_playbook, load_playbooks


class HuntingWorkbench:
    """Central orchestrator for threat hunting operations."""

    def __init__(self, db_path: str = "hunts.db", playbook_dir: str = "hunt_playbooks") -> None:
        self.db = HuntDatabase(db_path)
        self.playbook_dir = playbook_dir

    def new_hunt(
        self,
        hypothesis: str,
        tactic: str,
        name: str = "",
        analyst: str = "",
        technique_ids: list[str] | None = None,
        tags: list[str] | None = None,
    ) -> Hunt:
        """Create a new threat hunt."""
        now = datetime.utcnow().isoformat()
        hunt = Hunt(
            id=0,
            name=name or f"Hunt: {hypothesis[:50]}",
            hypothesis=hypothesis,
            tactic=tactic,
            status=HuntStatus.ACTIVE,
            analyst=analyst,
            technique_ids=technique_ids or [],
            tags=tags or [],
            created_at=now,
            updated_at=now,
        )
        hunt.id = self.db.create_hunt(hunt)
        return hunt

    def list_hunts(self, status: str | None = None) -> list[Hunt]:
        """List all hunts, optionally filtered by status."""
        return self.db.list_hunts(status)

    def get_hunt(self, hunt_id: int) -> Hunt | None:
        """Get a hunt by ID with all related data."""
        return self.db.get_hunt(hunt_id)

    def add_hypothesis(
        self,
        hunt_id: int,
        statement: str,
        tactic: str,
        technique_id: str | None = None,
        technique_name: str | None = None,
        rationale: str = "",
    ) -> Hypothesis:
        """Add a hypothesis to an existing hunt."""
        hyp = Hypothesis(
            id=0,
            hunt_id=hunt_id,
            statement=statement,
            tactic=tactic,
            technique_id=technique_id,
            technique_name=technique_name,
            rationale=rationale,
            created_at=datetime.utcnow().isoformat(),
        )
        hyp.id = self.db.add_hypothesis(hyp)
        return hyp

    def add_evidence_file(
        self,
        hunt_id: int,
        file_path: str,
        tags: list[str] | None = None,
        description: str = "",
    ) -> Evidence:
        """Add file-based evidence to a hunt."""
        ev = collect_file_evidence(hunt_id, file_path, tags, description)
        ev.id = self.db.add_evidence(ev)
        return ev

    def add_evidence_note(
        self,
        hunt_id: int,
        note: str,
        tags: list[str] | None = None,
    ) -> Evidence:
        """Add a note as evidence."""
        ev = collect_note(hunt_id, note, tags)
        ev.id = self.db.add_evidence(ev)
        return ev

    def add_finding(
        self,
        hunt_id: int,
        title: str,
        description: str,
        severity: str = "medium",
        technique_id: str | None = None,
        evidence_ids: list[int] | None = None,
        recommendation: str = "",
    ) -> Finding:
        """Record a finding from the hunt."""
        finding = Finding(
            id=0,
            hunt_id=hunt_id,
            title=title,
            description=description,
            severity=FindingSeverity(severity),
            technique_id=technique_id,
            evidence_ids=evidence_ids or [],
            recommendation=recommendation,
            created_at=datetime.utcnow().isoformat(),
        )
        finding.id = self.db.add_finding(finding)
        return finding

    def close_hunt(self, hunt_id: int, outcome: str) -> None:
        """Close a hunt with the given outcome."""
        hunt_outcome = HuntOutcome(outcome)
        self.db.update_hunt_status(hunt_id, HuntStatus.COMPLETED, hunt_outcome)

    def generate_queries(
        self,
        hunt_id: int,
        fmt: str = "kql",
    ) -> dict[str, list[str]]:
        """Generate hunting queries for a hunt's techniques."""
        hunt = self.db.get_hunt(hunt_id)
        if not hunt:
            return {}
        return get_all_queries_for_hunt(hunt.technique_ids, fmt)

    def run_playbook(self, playbook_path: str, fmt: str = "kql") -> list[Any]:
        """Execute a hunt playbook."""
        pb = load_playbook(playbook_path)
        return execute_playbook(pb, fmt)

    def close(self) -> None:
        self.db.close()
