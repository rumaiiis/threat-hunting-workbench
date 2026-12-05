"""Tests for CLI interface."""

import os
import tempfile

import pytest

from threat_hunting.cli import main


def test_cli_no_args(capsys):
    main([])
    captured = capsys.readouterr()
    assert "threat-hunt" in captured.out


def test_cli_demo(tmp_path):
    output = str(tmp_path / "demo.html")
    main(["demo", "-o", output])
    assert os.path.exists(output)


def test_cli_suggest(capsys):
    main(["suggest", "--max", "5"])
    captured = capsys.readouterr()
    assert "Suggested Hunt Hypotheses" in captured.out


def test_cli_templates(capsys):
    main(["templates"])
    captured = capsys.readouterr()
    assert "Total:" in captured.out


def test_cli_templates_by_tactic(capsys):
    main(["templates", "--tactic", "execution"])
    captured = capsys.readouterr()
    assert "T1059.001" in captured.out


def test_cli_queries_by_technique(capsys):
    main(["queries", "--technique", "T1059.001", "--format", "kql"])
    captured = capsys.readouterr()
    assert "SecurityEvent" in captured.out


def test_cli_queries_spl(capsys):
    main(["queries", "--technique", "T1003.001", "--format", "spl"])
    captured = capsys.readouterr()
    assert "index=" in captured.out


def test_cli_new_hunt(tmp_path):
    db = str(tmp_path / "test.db")
    main(["--db", db, "new", "--hypothesis", "Test hypothesis", "--tactic", "discovery"])


def test_cli_list_hunts(tmp_path, capsys):
    db = str(tmp_path / "test.db")
    main(["--db", db, "new", "--hypothesis", "Test", "--tactic", "discovery"])
    main(["--db", db, "list"])
    captured = capsys.readouterr()
    assert "Test" in captured.out


def test_cli_close_hunt(tmp_path):
    db = str(tmp_path / "test.db")
    main(["--db", db, "new", "--hypothesis", "Test", "--tactic", "discovery"])
    main(["--db", db, "close", "--hunt-id", "1", "--outcome", "refuted"])
