"""Tests for the main workbench engine."""

import os
import tempfile

import pytest

from threat_hunting.models import HuntStatus, HuntOutcome, FindingSeverity
from threat_hunting.workbench import HuntingWorkbench


@pytest.fixture
def wb():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    workbench = HuntingWorkbench(db_path=path)
    yield workbench
    workbench.close()
    os.unlink(path)


def test_new_hunt(wb):
    hunt = wb.new_hunt(
        hypothesis="Test lateral movement",
        tactic="lateral-movement",
        analyst="Tester",
    )
    assert hunt.id >= 1
    assert hunt.status == HuntStatus.ACTIVE
    assert hunt.analyst == "Tester"


def test_list_hunts(wb):
    wb.new_hunt(hypothesis="H1", tactic="discovery")
    wb.new_hunt(hypothesis="H2", tactic="execution")
    hunts = wb.list_hunts()
    assert len(hunts) == 2


def test_get_hunt(wb):
    hunt = wb.new_hunt(hypothesis="Test", tactic="discovery")
    retrieved = wb.get_hunt(hunt.id)
    assert retrieved is not None
    assert retrieved.hypothesis == "Test"


def test_add_hypothesis(wb):
    hunt = wb.new_hunt(hypothesis="Main hyp", tactic="discovery")
    hyp = wb.add_hypothesis(
        hunt.id, "Sub hypothesis", "discovery", "T1082", "System Info",
    )
    assert hyp.id >= 1
    assert hyp.technique_id == "T1082"


def test_add_evidence_note(wb):
    hunt = wb.new_hunt(hypothesis="Test", tactic="discovery")
    ev = wb.add_evidence_note(hunt.id, "Suspicious activity observed", ["obs"])
    assert ev.id >= 1
    assert ev.tags == ["obs"]


def test_add_finding(wb):
    hunt = wb.new_hunt(hypothesis="Test", tactic="discovery")
    finding = wb.add_finding(
        hunt.id, "LSASS dump detected", "procdump accessed lsass",
        severity="critical", technique_id="T1003.001",
    )
    assert finding.id >= 1
    assert finding.severity == FindingSeverity.CRITICAL


def test_close_hunt(wb):
    hunt = wb.new_hunt(hypothesis="Test", tactic="discovery")
    wb.close_hunt(hunt.id, "confirmed")
    closed = wb.get_hunt(hunt.id)
    assert closed.status == HuntStatus.COMPLETED
    assert closed.outcome == HuntOutcome.CONFIRMED


def test_generate_queries(wb):
    hunt = wb.new_hunt(
        hypothesis="Test", tactic="execution",
        technique_ids=["T1059.001"],
    )
    queries = wb.generate_queries(hunt.id, "kql")
    assert "T1059.001" in queries
    assert len(queries["T1059.001"]) >= 1


def test_generate_queries_no_techniques(wb):
    hunt = wb.new_hunt(hypothesis="Test", tactic="discovery")
    queries = wb.generate_queries(hunt.id, "kql")
    assert queries == {}
