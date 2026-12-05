"""HTML hunt report generator."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from threat_hunting.evidence.timeline import build_timeline, format_timeline_html
from threat_hunting.models import Hunt, HuntOutcome, HuntStatus


def generate_report(hunt: Hunt) -> str:
    """Generate a full HTML report for a completed hunt."""
    outcome_color = {
        HuntOutcome.CONFIRMED: "#e63946",
        HuntOutcome.REFUTED: "#2d6a4f",
        HuntOutcome.INCONCLUSIVE: "#e9c46a",
    }
    outcome_str = hunt.outcome.value.upper() if hunt.outcome else "IN PROGRESS"
    oc = outcome_color.get(hunt.outcome, "#6c757d") if hunt.outcome else "#6c757d"

    findings_html = _render_findings(hunt)
    evidence_html = _render_evidence(hunt)
    hypotheses_html = _render_hypotheses(hunt)
    timeline_html = _render_timeline(hunt)
    summary_svg = _render_summary_chart(hunt)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Hunt Report - {hunt.name}</title>
<style>
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{ font-family: 'Segoe UI', Tahoma, sans-serif; background: #0d1117; color: #c9d1d9; line-height: 1.6; }}
    .container {{ max-width: 1100px; margin: 0 auto; padding: 40px 20px; }}
    .header {{ background: linear-gradient(135deg, #161b22, #1a1a2e); border: 1px solid #30363d; border-radius: 8px; padding: 40px; margin-bottom: 30px; }}
    .header h1 {{ font-size: 1.8em; color: #58a6ff; margin-bottom: 10px; }}
    .outcome-badge {{ display: inline-block; padding: 6px 16px; border-radius: 20px; font-weight: bold; font-size: 0.9em; color: #fff; background: {oc}; }}
    .meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-top: 20px; }}
    .meta-item {{ background: #161b22; padding: 12px; border-radius: 6px; border: 1px solid #30363d; }}
    .meta-label {{ font-size: 0.75em; color: #8b949e; text-transform: uppercase; }}
    .meta-value {{ font-size: 1.1em; color: #e0e0e0; margin-top: 4px; }}
    .section {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 30px; margin-bottom: 20px; }}
    .section h2 {{ color: #58a6ff; font-size: 1.3em; margin-bottom: 15px; padding-bottom: 10px; border-bottom: 1px solid #30363d; }}
    .finding {{ background: #0d1117; border-left: 4px solid; padding: 15px; margin-bottom: 12px; border-radius: 0 6px 6px 0; }}
    .finding.critical {{ border-color: #e63946; }}
    .finding.high {{ border-color: #f4845f; }}
    .finding.medium {{ border-color: #e9c46a; }}
    .finding.low {{ border-color: #2d6a4f; }}
    .finding.informational {{ border-color: #58a6ff; }}
    .finding h3 {{ color: #e0e0e0; font-size: 1em; margin-bottom: 8px; }}
    .severity-badge {{ display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 0.75em; font-weight: bold; color: #fff; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
    th {{ background: #1a1a2e; color: #e0e0e0; padding: 10px; text-align: left; font-size: 0.85em; }}
    td {{ padding: 10px; border-bottom: 1px solid #30363d; font-size: 0.9em; }}
    tr:hover {{ background: #1c2333; }}
    .tag {{ display: inline-block; background: #2d6a4f; color: #fff; padding: 2px 8px; border-radius: 3px; font-size: 0.75em; margin: 2px; }}
    .chart-container {{ text-align: center; margin: 20px 0; }}
    @media print {{
        body {{ background: #fff; color: #000; }}
        .header {{ background: #f0f0f0; border-color: #ccc; }}
        .section {{ border-color: #ccc; background: #fff; }}
    }}
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1>{hunt.name}</h1>
        <p style="margin-bottom:15px;color:#8b949e">{hunt.hypothesis}</p>
        <span class="outcome-badge">{outcome_str}</span>
        <div class="meta">
            <div class="meta-item">
                <div class="meta-label">Tactic</div>
                <div class="meta-value">{hunt.tactic}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Analyst</div>
                <div class="meta-value">{hunt.analyst or 'N/A'}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Started</div>
                <div class="meta-value">{hunt.created_at[:10]}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Closed</div>
                <div class="meta-value">{hunt.closed_at[:10] if hunt.closed_at else 'Active'}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Evidence Items</div>
                <div class="meta-value">{len(hunt.evidence)}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Findings</div>
                <div class="meta-value">{len(hunt.findings)}</div>
            </div>
        </div>
    </div>

    {summary_svg}

    <div class="section">
        <h2>Hypotheses</h2>
        {hypotheses_html}
    </div>

    <div class="section">
        <h2>Findings</h2>
        {findings_html}
    </div>

    <div class="section">
        <h2>Evidence Timeline</h2>
        {timeline_html}
    </div>

    <div class="section">
        <h2>Evidence Inventory</h2>
        {evidence_html}
    </div>

    <div class="section" style="text-align:center;color:#8b949e;font-size:0.85em">
        <p>Generated by Threat Hunting Workbench on {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}</p>
    </div>
</div>
</body>
</html>"""


def _render_findings(hunt: Hunt) -> str:
    if not hunt.findings:
        return "<p style='color:#8b949e'>No findings recorded.</p>"

    sev_colors = {
        "critical": "#e63946",
        "high": "#f4845f",
        "medium": "#e9c46a",
        "low": "#2d6a4f",
        "informational": "#58a6ff",
    }

    html_parts = []
    for f in hunt.findings:
        sev = f.severity.value
        color = sev_colors.get(sev, "#6c757d")
        tech = f" [{f.technique_id}]" if f.technique_id else ""
        html_parts.append(f"""<div class="finding {sev}">
            <h3>{f.title}{tech}</h3>
            <span class="severity-badge" style="background:{color}">{sev.upper()}</span>
            <p style="margin-top:8px">{f.description}</p>
            {"<p style='margin-top:8px;color:#58a6ff'><strong>Recommendation:</strong> " + f.recommendation + "</p>" if f.recommendation else ""}
        </div>""")
    return "\n".join(html_parts)


def _render_evidence(hunt: Hunt) -> str:
    if not hunt.evidence:
        return "<p style='color:#8b949e'>No evidence collected.</p>"

    rows = []
    for e in hunt.evidence:
        tags = "".join(f'<span class="tag">{t}</span>' for t in e.tags)
        rows.append(f"""<tr>
            <td>{e.id}</td>
            <td>{e.evidence_type.value}</td>
            <td>{e.source}</td>
            <td>{e.description}</td>
            <td>{tags}</td>
            <td style="font-family:monospace;font-size:0.8em">{e.timestamp[:19]}</td>
        </tr>""")

    return f"""<table>
        <thead><tr><th>#</th><th>Type</th><th>Source</th><th>Description</th><th>Tags</th><th>Timestamp</th></tr></thead>
        <tbody>{"".join(rows)}</tbody>
    </table>"""


def _render_hypotheses(hunt: Hunt) -> str:
    if not hunt.hypotheses:
        return f'<p>{hunt.hypothesis}</p>'

    rows = []
    for h in hunt.hypotheses:
        status_color = {"confirmed": "#2d6a4f", "refuted": "#e63946", "untested": "#6c757d"}.get(h.status, "#6c757d")
        rows.append(f"""<tr>
            <td>{h.statement}</td>
            <td>{h.technique_id or 'N/A'}</td>
            <td><span style="color:{status_color};font-weight:bold">{h.status.upper()}</span></td>
        </tr>""")

    return f"""<table>
        <thead><tr><th>Hypothesis</th><th>Technique</th><th>Status</th></tr></thead>
        <tbody>{"".join(rows)}</tbody>
    </table>"""


def _render_timeline(hunt: Hunt) -> str:
    entries = build_timeline(hunt.evidence)
    return format_timeline_html(entries)


def _render_summary_chart(hunt: Hunt) -> str:
    total_findings = len(hunt.findings)
    if total_findings == 0:
        return ""

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for f in hunt.findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1

    colors = {"critical": "#e63946", "high": "#f4845f", "medium": "#e9c46a", "low": "#2d6a4f", "informational": "#58a6ff"}
    bars = []
    y = 10
    for sev, count in sev_counts.items():
        if count > 0:
            width = max(count / total_findings * 300, 30)
            bars.append(
                f'<rect x="120" y="{y}" width="{width}" height="22" rx="3" fill="{colors[sev]}"/>'
                f'<text x="115" y="{y + 16}" text-anchor="end" fill="#c9d1d9" font-size="12">{sev.capitalize()}</text>'
                f'<text x="{120 + width + 8}" y="{y + 16}" fill="#c9d1d9" font-size="12">{count}</text>'
            )
            y += 32

    svg_height = y + 10
    return f"""<div class="chart-container">
        <svg width="500" height="{svg_height}" xmlns="http://www.w3.org/2000/svg">
            {"".join(bars)}
        </svg>
    </div>"""
