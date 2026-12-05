"""Tests for hypothesis generator."""

import json
import os
import tempfile

from threat_hunting.hypotheses.generator import (
    load_coverage,
    identify_gaps,
    suggest_hypotheses,
    generate_hypothesis_report,
)


def test_load_coverage_valid():
    data = {
        "techniques": {
            "T1059.001": {"covered": True, "rules": 2},
            "T1003.001": {"covered": False, "rules": 0},
        }
    }
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    with open(path, "w") as f:
        json.dump(data, f)
    try:
        coverage = load_coverage(path)
        assert "techniques" in coverage
        assert len(coverage["techniques"]) == 2
    finally:
        os.unlink(path)


def test_load_coverage_missing_file():
    coverage = load_coverage("/nonexistent/file.json")
    assert coverage == {"techniques": {}}


def test_identify_gaps():
    coverage = {
        "techniques": {
            "T1059.001": {"covered": True},
            "T1003.001": {"covered": False},
            "T1021.001": {"covered": False},
        }
    }
    gaps = identify_gaps(coverage)
    assert "T1003.001" in gaps
    assert "T1021.001" in gaps
    assert "T1059.001" not in gaps


def test_suggest_hypotheses_no_input():
    suggestions = suggest_hypotheses(max_results=5)
    assert len(suggestions) == 5


def test_suggest_hypotheses_with_gaps():
    suggestions = suggest_hypotheses(
        gap_techniques=["T1059.001", "T1003.001"],
        max_results=5,
    )
    assert len(suggestions) == 5
    tech_ids = [s.technique_id for s in suggestions]
    assert "T1059.001" in tech_ids
    assert "T1003.001" in tech_ids


def test_generate_hypothesis_report():
    suggestions = suggest_hypotheses(max_results=3)
    report = generate_hypothesis_report(suggestions)
    assert "Suggested Hunt Hypotheses" in report
    assert "1." in report
