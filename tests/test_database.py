"""Tests for database layer."""

import os
import tempfile

import pytest

from threat_hunting.database import HuntDatabase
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


@pytest.fixture
def db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    database = HuntDatabase(path)
    yield database
    database.close()
    os.unlink(path)


def test_create_hunt(db):
    hunt = Hunt(
        id=0, name="Test Hunt", hypothesis="Test hypothesis",
        tactic="discovery", status=HuntStatus.ACTIVE,
        created_at="2026-01-01T00:00:00", updated_at="2026-01-01T00:00:00",
    )
    hunt_id = db.create_hunt(hunt)
    assert hunt_id >= 1


def test_get_hunt(db):
    hunt = Hunt(
        id=0, name="Test Hunt", hypothesis="Test hypothesis",
        tactic="discovery", status=HuntStatus.ACTIVE,
        created_at="2026-01-01T00:00:00", updated_at="2026-01-01T00:00:00",
    )
    hunt_id = db.create_hunt(hunt)
    retrieved = db.get_hunt(hunt_id)
    assert retrieved is not None
    assert retrieved.name == "Test Hunt"
    assert retrieved.hypothesis == "Test hypothesis"
    assert retrieved.status == HuntStatus.ACTIVE


def test_get_hunt_not_found(db):
    assert db.get_hunt(999) is None


def test_list_hunts(db):
    for i in range(3):
        hunt = Hunt(
            id=0, name=f"Hunt {i}", hypothesis=f"Hyp {i}",
            tactic="discovery", status=HuntStatus.ACTIVE,
            created_at="2026-01-01T00:00:00", updated_at="2026-01-01T00:00:00",
        )
        db.create_hunt(hunt)
    hunts = db.list_hunts()
    assert len(hunts) == 3


def test_list_hunts_by_status(db):
    for status in [HuntStatus.ACTIVE, HuntStatus.ACTIVE, HuntStatus.COMPLETED]:
        hunt = Hunt(
            id=0, name="Hunt", hypothesis="Hyp",
            tactic="discovery", status=status,
            created_at="2026-01-01T00:00:00", updated_at="2026-01-01T00:00:00",
        )
        db.create_hunt(hunt)
    active = db.list_hunts("active")
    assert len(active) == 2


def test_update_hunt_status(db):
    hunt = Hunt(
        id=0, name="Hunt", hypothesis="Hyp",
        tactic="discovery", status=HuntStatus.ACTIVE,
        created_at="2026-01-01T00:00:00", updated_at="2026-01-01T00:00:00",
    )
    hunt_id = db.create_hunt(hunt)
    db.update_hunt_status(hunt_id, HuntStatus.COMPLETED, HuntOutcome.CONFIRMED)
    retrieved = db.get_hunt(hunt_id)
    assert retrieved.status == HuntStatus.COMPLETED
    assert retrieved.outcome == HuntOutcome.CONFIRMED


def test_add_hypothesis(db):
    hunt = Hunt(
        id=0, name="Hunt", hypothesis="Hyp",
        tactic="discovery", status=HuntStatus.ACTIVE,
        created_at="2026-01-01T00:00:00", updated_at="2026-01-01T00:00:00",
    )
    hunt_id = db.create_hunt(hunt)
    hyp = Hypothesis(
        id=0, hunt_id=hunt_id, statement="Test hypothesis",
        tactic="discovery", technique_id="T1082",
        created_at="2026-01-01T00:00:00",
    )
    hyp_id = db.add_hypothesis(hyp)
    assert hyp_id >= 1

    hypotheses = db.get_hypotheses(hunt_id)
    assert len(hypotheses) == 1
    assert hypotheses[0].statement == "Test hypothesis"


def test_add_evidence(db):
    hunt = Hunt(
        id=0, name="Hunt", hypothesis="Hyp",
        tactic="discovery", status=HuntStatus.ACTIVE,
        created_at="2026-01-01T00:00:00", updated_at="2026-01-01T00:00:00",
    )
    hunt_id = db.create_hunt(hunt)
    ev = Evidence(
        id=0, hunt_id=hunt_id, source="test_source",
        evidence_type=EvidenceType.LOG,
        description="Test evidence", tags=["tag1"],
        timestamp="2026-01-01T01:00:00",
    )
    ev_id = db.add_evidence(ev)
    assert ev_id >= 1

    evidence = db.get_evidence(hunt_id)
    assert len(evidence) == 1
    assert evidence[0].source == "test_source"
    assert evidence[0].tags == ["tag1"]


def test_add_finding(db):
    hunt = Hunt(
        id=0, name="Hunt", hypothesis="Hyp",
        tactic="discovery", status=HuntStatus.ACTIVE,
        created_at="2026-01-01T00:00:00", updated_at="2026-01-01T00:00:00",
    )
    hunt_id = db.create_hunt(hunt)
    finding = Finding(
        id=0, hunt_id=hunt_id, title="Test Finding",
        description="Description", severity=FindingSeverity.HIGH,
        technique_id="T1003.001", evidence_ids=[1, 2],
        created_at="2026-01-01T02:00:00",
    )
    f_id = db.add_finding(finding)
    assert f_id >= 1

    findings = db.get_findings(hunt_id)
    assert len(findings) == 1
    assert findings[0].severity == FindingSeverity.HIGH
    assert findings[0].evidence_ids == [1, 2]


def test_full_hunt_retrieval(db):
    hunt = Hunt(
        id=0, name="Full Hunt", hypothesis="Full test",
        tactic="lateral-movement", status=HuntStatus.ACTIVE,
        created_at="2026-01-01T00:00:00", updated_at="2026-01-01T00:00:00",
    )
    hunt_id = db.create_hunt(hunt)

    db.add_hypothesis(Hypothesis(
        id=0, hunt_id=hunt_id, statement="Hyp 1",
        tactic="lateral-movement", created_at="2026-01-01T00:00:00",
    ))
    db.add_evidence(Evidence(
        id=0, hunt_id=hunt_id, source="src",
        timestamp="2026-01-01T00:00:00",
    ))
    db.add_finding(Finding(
        id=0, hunt_id=hunt_id, title="F1", description="D1",
        created_at="2026-01-01T00:00:00",
    ))

    full = db.get_hunt(hunt_id)
    assert len(full.hypotheses) == 1
    assert len(full.evidence) == 1
    assert len(full.findings) == 1
