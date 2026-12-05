"""Tests for hypothesis templates."""

from threat_hunting.hypotheses.templates import (
    HYPOTHESIS_TEMPLATES,
    get_templates_by_tactic,
    get_template_by_technique,
    list_all_tactics,
)


def test_template_count():
    assert len(HYPOTHESIS_TEMPLATES) >= 30


def test_all_templates_have_required_fields():
    for t in HYPOTHESIS_TEMPLATES:
        assert t.id, f"Missing id: {t}"
        assert t.tactic, f"Missing tactic: {t.id}"
        assert t.technique_id, f"Missing technique_id: {t.id}"
        assert t.hypothesis, f"Missing hypothesis: {t.id}"
        assert t.data_sources, f"Missing data_sources: {t.id}"


def test_get_templates_by_tactic():
    lateral = get_templates_by_tactic("lateral-movement")
    assert len(lateral) >= 2
    for t in lateral:
        assert t.tactic == "lateral-movement"


def test_get_templates_by_tactic_normalized():
    exec_templates = get_templates_by_tactic("execution")
    assert len(exec_templates) >= 2


def test_get_template_by_technique():
    t = get_template_by_technique("T1059.001")
    assert t is not None
    assert t.technique_name == "PowerShell"


def test_get_template_by_technique_not_found():
    assert get_template_by_technique("T9999") is None


def test_list_all_tactics():
    tactics = list_all_tactics()
    assert "lateral-movement" in tactics
    assert "execution" in tactics
    assert "credential-access" in tactics
    assert len(tactics) >= 8


def test_unique_template_ids():
    ids = [t.id for t in HYPOTHESIS_TEMPLATES]
    assert len(ids) == len(set(ids)), "Duplicate template IDs found"


def test_unique_technique_ids():
    tech_ids = [t.technique_id for t in HYPOTHESIS_TEMPLATES]
    assert len(tech_ids) == len(set(tech_ids)), "Duplicate technique IDs in templates"
