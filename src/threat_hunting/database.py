"""SQLite persistence layer for threat hunts."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from threat_hunting.models import (
    Evidence,
    EvidenceType,
    Finding,
    FindingSeverity,
    Hunt,
    HuntOutcome,
    HuntStatus,
    Hypothesis,
)


class HuntDatabase:
    """SQLite-backed storage for hunts, evidence, and findings."""

    def __init__(self, db_path: str = "hunts.db") -> None:
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self._init_tables()

    def _init_tables(self) -> None:
        cur = self.conn.cursor()
        cur.executescript("""
            CREATE TABLE IF NOT EXISTS hunts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                hypothesis TEXT NOT NULL,
                tactic TEXT NOT NULL,
                status TEXT DEFAULT 'planning',
                outcome TEXT,
                analyst TEXT DEFAULT '',
                technique_ids TEXT DEFAULT '[]',
                data_sources TEXT DEFAULT '[]',
                tags TEXT DEFAULT '[]',
                notes TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                closed_at TEXT
            );

            CREATE TABLE IF NOT EXISTS hypotheses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hunt_id INTEGER NOT NULL,
                statement TEXT NOT NULL,
                tactic TEXT NOT NULL,
                technique_id TEXT,
                technique_name TEXT,
                rationale TEXT DEFAULT '',
                data_sources TEXT DEFAULT '[]',
                status TEXT DEFAULT 'untested',
                created_at TEXT NOT NULL,
                FOREIGN KEY (hunt_id) REFERENCES hunts(id)
            );

            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hunt_id INTEGER NOT NULL,
                source TEXT NOT NULL,
                evidence_type TEXT DEFAULT 'note',
                description TEXT DEFAULT '',
                tags TEXT DEFAULT '[]',
                timestamp TEXT NOT NULL,
                metadata TEXT DEFAULT '{}',
                FOREIGN KEY (hunt_id) REFERENCES hunts(id)
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hunt_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT DEFAULT 'medium',
                technique_id TEXT,
                evidence_ids TEXT DEFAULT '[]',
                recommendation TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (hunt_id) REFERENCES hunts(id)
            );
        """)
        self.conn.commit()

    def create_hunt(self, hunt: Hunt) -> int:
        cur = self.conn.cursor()
        cur.execute(
            """INSERT INTO hunts (name, hypothesis, tactic, status, analyst,
               technique_ids, data_sources, tags, notes, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                hunt.name,
                hunt.hypothesis,
                hunt.tactic,
                hunt.status.value,
                hunt.analyst,
                json.dumps(hunt.technique_ids),
                json.dumps(hunt.data_sources),
                json.dumps(hunt.tags),
                hunt.notes,
                hunt.created_at,
                hunt.updated_at,
            ),
        )
        self.conn.commit()
        return cur.lastrowid  # type: ignore[return-value]

    def get_hunt(self, hunt_id: int) -> Hunt | None:
        cur = self.conn.cursor()
        cur.execute("SELECT * FROM hunts WHERE id = ?", (hunt_id,))
        row = cur.fetchone()
        if not row:
            return None
        hunt = self._row_to_hunt(row)
        hunt.hypotheses = self.get_hypotheses(hunt_id)
        hunt.evidence = self.get_evidence(hunt_id)
        hunt.findings = self.get_findings(hunt_id)
        return hunt

    def list_hunts(self, status: str | None = None) -> list[Hunt]:
        cur = self.conn.cursor()
        if status:
            cur.execute("SELECT * FROM hunts WHERE status = ? ORDER BY id DESC", (status,))
        else:
            cur.execute("SELECT * FROM hunts ORDER BY id DESC")
        return [self._row_to_hunt(row) for row in cur.fetchall()]

    def update_hunt_status(self, hunt_id: int, status: HuntStatus,
                           outcome: HuntOutcome | None = None) -> None:
        from datetime import datetime

        cur = self.conn.cursor()
        now = datetime.utcnow().isoformat()
        if outcome:
            cur.execute(
                "UPDATE hunts SET status = ?, outcome = ?, updated_at = ?, closed_at = ? WHERE id = ?",
                (status.value, outcome.value, now, now, hunt_id),
            )
        else:
            cur.execute(
                "UPDATE hunts SET status = ?, updated_at = ? WHERE id = ?",
                (status.value, now, hunt_id),
            )
        self.conn.commit()

    def add_hypothesis(self, hyp: Hypothesis) -> int:
        cur = self.conn.cursor()
        cur.execute(
            """INSERT INTO hypotheses (hunt_id, statement, tactic, technique_id,
               technique_name, rationale, data_sources, status, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                hyp.hunt_id,
                hyp.statement,
                hyp.tactic,
                hyp.technique_id,
                hyp.technique_name,
                hyp.rationale,
                json.dumps(hyp.data_sources),
                hyp.status,
                hyp.created_at,
            ),
        )
        self.conn.commit()
        return cur.lastrowid  # type: ignore[return-value]

    def get_hypotheses(self, hunt_id: int) -> list[Hypothesis]:
        cur = self.conn.cursor()
        cur.execute("SELECT * FROM hypotheses WHERE hunt_id = ?", (hunt_id,))
        return [
            Hypothesis(
                id=row["id"],
                hunt_id=row["hunt_id"],
                statement=row["statement"],
                tactic=row["tactic"],
                technique_id=row["technique_id"],
                technique_name=row["technique_name"],
                rationale=row["rationale"],
                data_sources=json.loads(row["data_sources"]),
                status=row["status"],
                created_at=row["created_at"],
            )
            for row in cur.fetchall()
        ]

    def add_evidence(self, ev: Evidence) -> int:
        cur = self.conn.cursor()
        cur.execute(
            """INSERT INTO evidence (hunt_id, source, evidence_type, description,
               tags, timestamp, metadata) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                ev.hunt_id,
                ev.source,
                ev.evidence_type.value,
                ev.description,
                json.dumps(ev.tags),
                ev.timestamp,
                json.dumps(ev.metadata),
            ),
        )
        self.conn.commit()
        return cur.lastrowid  # type: ignore[return-value]

    def get_evidence(self, hunt_id: int) -> list[Evidence]:
        cur = self.conn.cursor()
        cur.execute("SELECT * FROM evidence WHERE hunt_id = ?", (hunt_id,))
        return [
            Evidence(
                id=row["id"],
                hunt_id=row["hunt_id"],
                source=row["source"],
                evidence_type=EvidenceType(row["evidence_type"]),
                description=row["description"],
                tags=json.loads(row["tags"]),
                timestamp=row["timestamp"],
                metadata=json.loads(row["metadata"]),
            )
            for row in cur.fetchall()
        ]

    def add_finding(self, finding: Finding) -> int:
        cur = self.conn.cursor()
        cur.execute(
            """INSERT INTO findings (hunt_id, title, description, severity,
               technique_id, evidence_ids, recommendation, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                finding.hunt_id,
                finding.title,
                finding.description,
                finding.severity.value,
                finding.technique_id,
                json.dumps(finding.evidence_ids),
                finding.recommendation,
                finding.created_at,
            ),
        )
        self.conn.commit()
        return cur.lastrowid  # type: ignore[return-value]

    def get_findings(self, hunt_id: int) -> list[Finding]:
        cur = self.conn.cursor()
        cur.execute("SELECT * FROM findings WHERE hunt_id = ?", (hunt_id,))
        return [
            Finding(
                id=row["id"],
                hunt_id=row["hunt_id"],
                title=row["title"],
                description=row["description"],
                severity=FindingSeverity(row["severity"]),
                technique_id=row["technique_id"],
                evidence_ids=json.loads(row["evidence_ids"]),
                recommendation=row["recommendation"],
                created_at=row["created_at"],
            )
            for row in cur.fetchall()
        ]

    def _row_to_hunt(self, row: sqlite3.Row) -> Hunt:
        outcome = HuntOutcome(row["outcome"]) if row["outcome"] else None
        return Hunt(
            id=row["id"],
            name=row["name"],
            hypothesis=row["hypothesis"],
            tactic=row["tactic"],
            status=HuntStatus(row["status"]),
            outcome=outcome,
            analyst=row["analyst"],
            technique_ids=json.loads(row["technique_ids"]),
            data_sources=json.loads(row["data_sources"]),
            tags=json.loads(row["tags"]),
            notes=row["notes"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            closed_at=row["closed_at"],
        )

    def close(self) -> None:
        self.conn.close()
