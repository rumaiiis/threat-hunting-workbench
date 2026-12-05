"""Tests for evidence collection."""

import os
import tempfile

from threat_hunting.evidence.collector import (
    collect_file_evidence,
    collect_query_evidence,
    collect_note,
)
from threat_hunting.evidence.timeline import build_timeline, format_timeline_text, format_timeline_html
from threat_hunting.models import Evidence, EvidenceType


def test_collect_file_evidence():
    fd, path = tempfile.mkstemp(suffix=".log")
    os.close(fd)
    with open(path, "w") as f:
        f.write("test log data")

    try:
        ev = collect_file_evidence(1, path, ["test-tag"], "Test file")
        assert ev.hunt_id == 1
        assert ev.evidence_type == EvidenceType.LOG
        assert ev.tags == ["test-tag"]
        assert ev.metadata["sha256"]
        assert ev.metadata["file_size"] > 0
    finally:
        os.unlink(path)


def test_collect_file_evidence_pcap():
    ev = collect_file_evidence(1, "/tmp/nonexistent.pcap")
    assert ev.evidence_type == EvidenceType.PCAP


def test_collect_file_evidence_screenshot():
    ev = collect_file_evidence(1, "/tmp/screen.png")
    assert ev.evidence_type == EvidenceType.SCREENSHOT


def test_collect_query_evidence():
    ev = collect_query_evidence(1, "SELECT * FROM events", 42, "splunk")
    assert ev.evidence_type == EvidenceType.QUERY_RESULT
    assert ev.metadata["result_count"] == 42
    assert ev.metadata["platform"] == "splunk"


def test_collect_note():
    ev = collect_note(1, "Analyst observation", ["obs"])
    assert ev.evidence_type == EvidenceType.NOTE
    assert ev.description == "Analyst observation"
    assert ev.tags == ["obs"]


def test_build_timeline():
    evidence = [
        Evidence(id=1, hunt_id=1, source="src1", timestamp="2026-01-01T02:00:00", tags=["b"]),
        Evidence(id=2, hunt_id=1, source="src2", timestamp="2026-01-01T01:00:00", tags=["a"]),
    ]
    timeline = build_timeline(evidence)
    assert len(timeline) == 2
    assert timeline[0].timestamp < timeline[1].timestamp


def test_format_timeline_text():
    evidence = [
        Evidence(id=1, hunt_id=1, source="src1", description="First", timestamp="2026-01-01T01:00:00", tags=["a"]),
    ]
    timeline = build_timeline(evidence)
    text = format_timeline_text(timeline)
    assert "src1" in text
    assert "First" in text


def test_format_timeline_html():
    evidence = [
        Evidence(id=1, hunt_id=1, source="src1", description="First", timestamp="2026-01-01T01:00:00", tags=["tag1"]),
    ]
    timeline = build_timeline(evidence)
    html = format_timeline_html(timeline)
    assert "<table" in html
    assert "tag1" in html


def test_format_timeline_empty():
    text = format_timeline_text([])
    assert "No evidence" in text
    html = format_timeline_html([])
    assert "No evidence" in html
