"""Tests for query templates."""

from threat_hunting.queries.kql import (
    KQL_TEMPLATES,
    get_kql_by_technique,
    get_kql_by_tactic,
    format_kql_query,
)
from threat_hunting.queries.spl import (
    SPL_TEMPLATES,
    get_spl_by_technique,
    get_spl_by_tactic,
    format_spl_query,
)
from threat_hunting.queries.sigma import (
    SIGMA_TEMPLATES,
    get_sigma_by_technique,
    render_sigma_yaml,
)


def test_kql_template_count():
    assert len(KQL_TEMPLATES) >= 15


def test_spl_template_count():
    assert len(SPL_TEMPLATES) >= 13


def test_sigma_template_count():
    assert len(SIGMA_TEMPLATES) >= 7


def test_kql_all_have_query():
    for t in KQL_TEMPLATES:
        assert t.query, f"Missing query: {t.name}"
        assert t.technique_id, f"Missing technique_id: {t.name}"


def test_spl_all_have_query():
    for t in SPL_TEMPLATES:
        assert t.query, f"Missing query: {t.name}"
        assert t.technique_id, f"Missing technique_id: {t.name}"


def test_get_kql_by_technique():
    results = get_kql_by_technique("T1059.001")
    assert len(results) >= 1
    assert results[0].platform == "sentinel"


def test_get_spl_by_technique():
    results = get_spl_by_technique("T1059.001")
    assert len(results) >= 1
    assert results[0].platform == "splunk"


def test_get_kql_by_tactic():
    results = get_kql_by_tactic("lateral-movement")
    assert len(results) >= 2


def test_get_spl_by_tactic():
    results = get_spl_by_tactic("lateral-movement")
    assert len(results) >= 2


def test_format_kql_query():
    templates = get_kql_by_technique("T1059.001")
    formatted = format_kql_query(templates[0])
    assert "T1059.001" in formatted
    assert "SecurityEvent" in formatted


def test_format_spl_query():
    templates = get_spl_by_technique("T1059.001")
    formatted = format_spl_query(templates[0])
    assert "T1059.001" in formatted
    assert "index=" in formatted


def test_get_sigma_by_technique():
    results = get_sigma_by_technique("T1059.001")
    assert len(results) >= 1


def test_render_sigma_yaml():
    templates = get_sigma_by_technique("T1059.001")
    rendered = render_sigma_yaml(templates[0])
    assert "title:" in rendered
    assert "detection:" in rendered


def test_kql_no_empty_queries():
    for t in KQL_TEMPLATES:
        assert len(t.query.strip()) > 10, f"Query too short: {t.name}"


def test_spl_no_empty_queries():
    for t in SPL_TEMPLATES:
        assert len(t.query.strip()) > 10, f"Query too short: {t.name}"
