"""Tests for report generation."""

from threat_hunting.demo import create_demo_hunt, run_demo
from threat_hunting.reporter import generate_report

import os
import tempfile


def test_generate_report_demo():
    hunt = create_demo_hunt()
    html = generate_report(hunt)
    assert "<!DOCTYPE html>" in html
    assert hunt.name in html
    assert "CONFIRMED" in html
    assert "Evidence Timeline" in html
    assert "Findings" in html


def test_report_contains_findings():
    hunt = create_demo_hunt()
    html = generate_report(hunt)
    assert "LSASS credential dumping" in html
    assert "Lateral movement via RDP" in html
    assert "CRITICAL" in html


def test_report_contains_evidence():
    hunt = create_demo_hunt()
    html = generate_report(hunt)
    assert "Sentinel KQL Query" in html
    assert "Sysmon Event ID 10" in html


def test_report_contains_hypotheses():
    hunt = create_demo_hunt()
    html = generate_report(hunt)
    assert "T1021.001" in html
    assert "T1003.001" in html


def test_report_contains_svg_chart():
    hunt = create_demo_hunt()
    html = generate_report(hunt)
    assert "<svg" in html


def test_run_demo():
    fd, path = tempfile.mkstemp(suffix=".html")
    os.close(fd)
    try:
        result = run_demo(path)
        assert os.path.exists(result)
        with open(result) as f:
            content = f.read()
        assert len(content) > 5000
        assert "Hunt Report" in content
    finally:
        os.unlink(path)
