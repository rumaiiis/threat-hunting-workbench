"""Build evidence timelines from collected artifacts."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from threat_hunting.models import Evidence


@dataclass
class TimelineEntry:
    timestamp: str
    source: str
    description: str
    evidence_id: int
    tags: list[str]


def build_timeline(evidence_list: list[Evidence]) -> list[TimelineEntry]:
    """Build a chronological timeline from evidence items."""
    entries = [
        TimelineEntry(
            timestamp=e.timestamp,
            source=e.source,
            description=e.description,
            evidence_id=e.id,
            tags=e.tags,
        )
        for e in evidence_list
    ]
    entries.sort(key=lambda e: e.timestamp)
    return entries


def format_timeline_text(entries: list[TimelineEntry]) -> str:
    """Format timeline entries as readable text."""
    if not entries:
        return "No evidence collected yet."

    lines = ["Evidence Timeline", "=" * 60, ""]
    for entry in entries:
        tag_str = f" [{', '.join(entry.tags)}]" if entry.tags else ""
        lines.append(f"  {entry.timestamp}  |  {entry.source}")
        lines.append(f"    {entry.description}{tag_str}")
        lines.append("")
    return "\n".join(lines)


def format_timeline_html(entries: list[TimelineEntry]) -> str:
    """Format timeline entries as HTML."""
    if not entries:
        return "<p>No evidence collected yet.</p>"

    rows = []
    for entry in entries:
        tag_badges = "".join(
            f'<span style="background:#2d6a4f;color:#fff;padding:2px 6px;'
            f'border-radius:3px;font-size:0.75em;margin-right:4px">{t}</span>'
            for t in entry.tags
        )
        rows.append(f"""<tr>
            <td style="white-space:nowrap;font-family:monospace">{entry.timestamp}</td>
            <td>{entry.source}</td>
            <td>{entry.description} {tag_badges}</td>
        </tr>""")

    return f"""<table style="width:100%;border-collapse:collapse">
        <thead><tr style="background:#1a1a2e;color:#e0e0e0">
            <th style="padding:8px;text-align:left">Timestamp</th>
            <th style="padding:8px;text-align:left">Source</th>
            <th style="padding:8px;text-align:left">Description</th>
        </tr></thead>
        <tbody>{"".join(rows)}</tbody>
    </table>"""
