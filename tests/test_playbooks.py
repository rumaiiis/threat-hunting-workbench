"""Tests for playbook loading and execution."""

import os
import tempfile

import pytest
import yaml

from threat_hunting.playbooks.loader import load_playbook, load_playbooks, validate_playbook
from threat_hunting.playbooks.executor import execute_playbook, get_all_queries_for_hunt


@pytest.fixture
def playbook_dir():
    return os.path.join(os.path.dirname(os.path.dirname(__file__)), "hunt_playbooks")


@pytest.fixture
def sample_playbook_path():
    data = {
        "name": "Test Playbook",
        "description": "Test description",
        "tactic": "execution",
        "technique_id": "T1059.001",
        "technique_name": "PowerShell",
        "hypothesis_template": "Test hypothesis",
        "data_sources": ["Process Creation"],
        "hunt_steps": [
            {"action": "query", "description": "Run detection query"},
            {"action": "investigate", "description": "Review results"},
            {"action": "collect", "description": "Gather evidence"},
        ],
    }
    fd, path = tempfile.mkstemp(suffix=".yml")
    os.close(fd)
    with open(path, "w") as f:
        yaml.dump(data, f)
    yield path
    os.unlink(path)


def test_load_playbook(sample_playbook_path):
    pb = load_playbook(sample_playbook_path)
    assert pb.name == "Test Playbook"
    assert pb.technique_id == "T1059.001"
    assert len(pb.hunt_steps) == 3


def test_load_playbooks_from_dir(playbook_dir):
    playbooks = load_playbooks(playbook_dir)
    assert len(playbooks) >= 8


def test_load_playbooks_empty_dir():
    playbooks = load_playbooks("/nonexistent/dir")
    assert playbooks == []


def test_validate_playbook_valid():
    data = {
        "name": "Test",
        "description": "Test",
        "tactic": "execution",
        "technique_id": "T1059.001",
    }
    errors = validate_playbook(data)
    assert errors == []


def test_validate_playbook_missing_fields():
    errors = validate_playbook({"name": "Test"})
    assert len(errors) >= 2


def test_validate_playbook_bad_steps():
    data = {
        "name": "Test",
        "description": "Test",
        "tactic": "execution",
        "technique_id": "T1059.001",
        "hunt_steps": ["not a dict"],
    }
    errors = validate_playbook(data)
    assert any("mapping" in e for e in errors)


def test_execute_playbook(sample_playbook_path):
    pb = load_playbook(sample_playbook_path)
    results = execute_playbook(pb, "kql")
    assert len(results) == 3
    assert results[0].action == "query"
    assert results[0].status == "generated"
    assert len(results[0].queries_generated) >= 1


def test_execute_playbook_spl(sample_playbook_path):
    pb = load_playbook(sample_playbook_path)
    results = execute_playbook(pb, "spl")
    assert len(results) == 3
    assert results[0].action == "query"


def test_get_all_queries_for_hunt():
    queries = get_all_queries_for_hunt(["T1059.001", "T1003.001"], "kql")
    assert "T1059.001" in queries
    assert "T1003.001" in queries
    assert len(queries["T1059.001"]) >= 1
