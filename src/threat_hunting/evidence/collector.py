"""Evidence collection and tagging."""

from __future__ import annotations

import hashlib
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from threat_hunting.models import Evidence, EvidenceType


def collect_file_evidence(
    hunt_id: int,
    file_path: str,
    tags: list[str] | None = None,
    description: str = "",
) -> Evidence:
    """Create an evidence record from a file."""
    path = Path(file_path)
    file_hash = ""
    file_size = 0

    if path.exists():
        file_size = path.stat().st_size
        with open(path, "rb") as f:
            file_hash = hashlib.sha256(f.read()).hexdigest()

    ext = path.suffix.lower()
    type_map = {
        ".pcap": EvidenceType.PCAP,
        ".pcapng": EvidenceType.PCAP,
        ".log": EvidenceType.LOG,
        ".evtx": EvidenceType.LOG,
        ".csv": EvidenceType.LOG,
        ".png": EvidenceType.SCREENSHOT,
        ".jpg": EvidenceType.SCREENSHOT,
    }
    evidence_type = type_map.get(ext, EvidenceType.FILE)

    return Evidence(
        id=0,
        hunt_id=hunt_id,
        source=str(path.absolute()),
        evidence_type=evidence_type,
        description=description or f"File evidence: {path.name}",
        tags=tags or [],
        timestamp=datetime.utcnow().isoformat(),
        metadata={
            "filename": path.name,
            "file_size": file_size,
            "sha256": file_hash,
            "extension": ext,
        },
    )


def collect_query_evidence(
    hunt_id: int,
    query: str,
    result_count: int,
    platform: str = "sentinel",
    tags: list[str] | None = None,
    description: str = "",
) -> Evidence:
    """Create evidence from a query execution result."""
    return Evidence(
        id=0,
        hunt_id=hunt_id,
        source=f"query:{platform}",
        evidence_type=EvidenceType.QUERY_RESULT,
        description=description or f"Query result ({result_count} rows)",
        tags=tags or [],
        timestamp=datetime.utcnow().isoformat(),
        metadata={
            "query": query,
            "result_count": result_count,
            "platform": platform,
        },
    )


def collect_note(
    hunt_id: int,
    note: str,
    tags: list[str] | None = None,
) -> Evidence:
    """Create a free-text note as evidence."""
    return Evidence(
        id=0,
        hunt_id=hunt_id,
        source="analyst_note",
        evidence_type=EvidenceType.NOTE,
        description=note,
        tags=tags or [],
        timestamp=datetime.utcnow().isoformat(),
    )
