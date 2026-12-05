"""Data models for threat hunting workbench."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


class HuntStatus(enum.Enum):
    PLANNING = "planning"
    ACTIVE = "active"
    COMPLETED = "completed"
    ABANDONED = "abandoned"


class HuntOutcome(enum.Enum):
    CONFIRMED = "confirmed"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


class EvidenceType(enum.Enum):
    LOG = "log"
    PCAP = "pcap"
    FILE = "file"
    SCREENSHOT = "screenshot"
    QUERY_RESULT = "query_result"
    NOTE = "note"


class FindingSeverity(enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


@dataclass
class Hypothesis:
    id: int
    hunt_id: int
    statement: str
    tactic: str
    technique_id: str | None = None
    technique_name: str | None = None
    rationale: str = ""
    data_sources: list[str] = field(default_factory=list)
    status: str = "untested"
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())


@dataclass
class Evidence:
    id: int
    hunt_id: int
    source: str
    evidence_type: EvidenceType = EvidenceType.NOTE
    description: str = ""
    tags: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    id: int
    hunt_id: int
    title: str
    description: str
    severity: FindingSeverity = FindingSeverity.MEDIUM
    technique_id: str | None = None
    evidence_ids: list[int] = field(default_factory=list)
    recommendation: str = ""
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())


@dataclass
class Hunt:
    id: int
    name: str
    hypothesis: str
    tactic: str
    status: HuntStatus = HuntStatus.PLANNING
    outcome: HuntOutcome | None = None
    analyst: str = ""
    technique_ids: list[str] = field(default_factory=list)
    data_sources: list[str] = field(default_factory=list)
    hypotheses: list[Hypothesis] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    notes: str = ""
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    updated_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    closed_at: str | None = None


@dataclass
class HuntPlaybook:
    name: str
    description: str
    tactic: str
    technique_id: str
    technique_name: str
    hypothesis_template: str
    data_sources: list[str] = field(default_factory=list)
    hunt_steps: list[dict[str, Any]] = field(default_factory=list)
    queries: dict[str, str] = field(default_factory=dict)
    indicators: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)


@dataclass
class QueryTemplate:
    name: str
    description: str
    technique_id: str
    tactic: str
    query: str
    platform: str
    data_source: str
    parameters: list[str] = field(default_factory=list)
