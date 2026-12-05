"""Tests for data models."""

from threat_hunting.models import (
    Evidence,
    EvidenceType,
    Finding,
    FindingSeverity,
    Hunt,
    HuntOutcome,
    HuntStatus,
    Hypothesis,
    HuntPlaybook,
    QueryTemplate,
)


def test_hunt_creation():
    hunt = Hunt(id=1, name="Test Hunt", hypothesis="Test", tactic="discovery")
    assert hunt.status == HuntStatus.PLANNING
    assert hunt.outcome is None
    assert hunt.findings == []
    assert hunt.evidence == []


def test_hunt_status_values():
    assert HuntStatus.PLANNING.value == "planning"
    assert HuntStatus.ACTIVE.value == "active"
    assert HuntStatus.COMPLETED.value == "completed"


def test_hunt_outcome_values():
    assert HuntOutcome.CONFIRMED.value == "confirmed"
    assert HuntOutcome.REFUTED.value == "refuted"
    assert HuntOutcome.INCONCLUSIVE.value == "inconclusive"


def test_evidence_types():
    assert EvidenceType.LOG.value == "log"
    assert EvidenceType.PCAP.value == "pcap"
    assert EvidenceType.QUERY_RESULT.value == "query_result"


def test_finding_severity():
    assert FindingSeverity.CRITICAL.value == "critical"
    assert FindingSeverity.HIGH.value == "high"
    assert FindingSeverity.MEDIUM.value == "medium"


def test_hypothesis_defaults():
    hyp = Hypothesis(id=1, hunt_id=1, statement="Test", tactic="discovery")
    assert hyp.status == "untested"
    assert hyp.technique_id is None
    assert hyp.data_sources == []


def test_finding_defaults():
    f = Finding(id=1, hunt_id=1, title="Test", description="Desc")
    assert f.severity == FindingSeverity.MEDIUM
    assert f.evidence_ids == []


def test_hunt_playbook_defaults():
    pb = HuntPlaybook(
        name="test", description="test", tactic="discovery",
        technique_id="T1082", technique_name="System Info",
        hypothesis_template="Test hypothesis",
    )
    assert pb.data_sources == []
    assert pb.hunt_steps == []
    assert pb.queries == {}


def test_query_template():
    qt = QueryTemplate(
        name="test", description="test", technique_id="T1082",
        tactic="discovery", query="SELECT *", platform="sentinel",
        data_source="SecurityEvent",
    )
    assert qt.parameters == []
    assert qt.platform == "sentinel"
