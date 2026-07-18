"""Turn logged findings + entries into a draft report."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .db import SEVERITY_ORDER, Database

MAX_EVIDENCE_CHARS = 2000

SEVERITY_COLOR = {
    "critical": "8B0000",
    "high": "C0392B",
    "medium": "D68910",
    "low": "2E86C1",
    "info": "5D6D7E",
}


def _truncate(text: str, limit: int = MAX_EVIDENCE_CHARS) -> str:
    if text is None:
        return ""
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated, {len(text) - limit} more characters]"


def _severity_counts(findings) -> dict:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def _group_by_host(findings) -> dict[str, list]:
    grouped: dict[str, list] = {}
    for f in findings:
        host = f["host"] or "(unspecified host)"
        grouped.setdefault(host, []).append(f)
    return grouped


def build_report_data(db: Database, engagement_row) -> dict:
    """Assemble a plain-data dict describing the full report. Shared by all exporters."""
    engagement_id = engagement_row["id"]
    findings = db.list_findings(engagement_id)
    entries = db.list_entries(engagement_id)
    entries_by_id = {e["id"]: e for e in entries}

    return {
        "name": engagement_row["name"],
        "description": engagement_row["description"] or "",
        "created_at": engagement_row["created_at"],
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "findings": findings,
        "entries": entries,
        "entries_by_id": entries_by_id,
        "severity_counts": _severity_counts(findings),
        "grouped_findings": _group_by_host(findings),
        "hosts": db.list_hosts(engagement_id),
    }


def render_markdown(data: dict) -> str:
    lines = []
    lines.append(f"# Engagement Report: {data['name']}")
    lines.append("")
    if data["description"]:
        lines.append(f"_{data['description']}_")
        lines.append("")
    lines.append(f"- **Started:** {data['created_at']}")
    lines.append(f"- **Report generated:** {data['generated_at']}")
    lines.append(f"- **Hosts touched:** {len(data['hosts'])}")
    lines.append(f"- **Total findings:** {len(data['findings'])}")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in SEVERITY_ORDER:
        lines.append(f"| {sev.capitalize()} | {data['severity_counts'].get(sev, 0)} |")
    lines.append("")

    if not data["findings"]:
        lines.append("_No findings have been flagged yet. Use `kalinote flag` or `kalinote finding add` to record some._")
        lines.append("")
    else:
        lines.append("## Findings by Host")
        lines.append("")
        for host, host_findings in data["grouped_findings"].items():
            lines.append(f"### {host}")
            lines.append("")
            for f in host_findings:
                lines.append(f"#### [{f['severity'].upper()}] {f['title']}")
                lines.append("")
                if f["note"]:
                    lines.append(f["note"])
                    lines.append("")
                if f["remediation"]:
                    lines.append(f"**Remediation:** {f['remediation']}")
                    lines.append("")
                entry = data["entries_by_id"].get(f["entry_id"]) if f["entry_id"] else None
                if entry:
                    lines.append("**Evidence:**")
                    lines.append("")
                    lines.append(f"Command: `{entry['command']}`")
                    lines.append("")
                    lines.append("```")
                    lines.append(_truncate(entry["stdout"] or "(no output captured)"))
                    lines.append("```")
                    lines.append("")

    lines.append("## Appendix: Full Activity Log")
    lines.append("")
    if not data["entries"]:
        lines.append("_No commands logged._")
    else:
        lines.append("| # | Time | Target | Tool | Command |")
        lines.append("|---|---|---|---|---|")
        for e in data["entries"]:
            cmd = (e["command"] or "").replace("|", "\\|")
            lines.append(f"| {e['id']} | {e['ts']} | {e['target'] or ''} | {e['tool'] or ''} | `{cmd}` |")
    lines.append("")

    return "\n".join(lines)


def render_json(data: dict) -> str:
    def row_to_dict(row):
        return {k: row[k] for k in row.keys()}

    serializable = {
        "name": data["name"],
        "description": data["description"],
        "created_at": data["created_at"],
        "generated_at": data["generated_at"],
        "severity_counts": data["severity_counts"],
        "hosts": data["hosts"],
        "findings": [row_to_dict(f) for f in data["findings"]],
        "entries": [row_to_dict(e) for e in data["entries"]],
    }
    return json.dumps(serializable, indent=2, default=str)


def render_docx(data: dict, output_path: str | Path) -> None:
    from docx import Document
    from docx.shared import Pt, RGBColor, Inches
    from docx.enum.text import WD_ALIGN_PARAGRAPH

    doc = Document()

    title = doc.add_heading(f"Engagement Report: {data['name']}", level=0)

    if data["description"]:
        p = doc.add_paragraph(data["description"])
        p.italic = True

    meta = doc.add_paragraph()
    meta.add_run(f"Started: {data['created_at']}\n").bold = False
    meta.add_run(f"Report generated: {data['generated_at']}\n")
    meta.add_run(f"Hosts touched: {len(data['hosts'])}\n")
    meta.add_run(f"Total findings: {len(data['findings'])}")

    doc.add_heading("Summary", level=1)
    table = doc.add_table(rows=1, cols=2)
    table.style = "Light Grid Accent 1"
    hdr = table.rows[0].cells
    hdr[0].text = "Severity"
    hdr[1].text = "Count"
    for sev in SEVERITY_ORDER:
        row = table.add_row().cells
        row[0].text = sev.capitalize()
        row[1].text = str(data["severity_counts"].get(sev, 0))

    if not data["findings"]:
        doc.add_paragraph(
            "No findings have been flagged yet. Use `kalinote flag` or "
            "`kalinote finding add` to record some."
        )
    else:
        doc.add_heading("Findings by Host", level=1)
        for host, host_findings in data["grouped_findings"].items():
            doc.add_heading(host, level=2)
            for f in host_findings:
                h = doc.add_heading(level=3)
                run = h.add_run(f"[{f['severity'].upper()}] {f['title']}")
                color_hex = SEVERITY_COLOR.get(f["severity"], "000000")
                run.font.color.rgb = RGBColor.from_string(color_hex)

                if f["note"]:
                    doc.add_paragraph(f["note"])
                if f["remediation"]:
                    p = doc.add_paragraph()
                    p.add_run("Remediation: ").bold = True
                    p.add_run(f["remediation"])

                entry = data["entries_by_id"].get(f["entry_id"]) if f["entry_id"] else None
                if entry:
                    p = doc.add_paragraph()
                    p.add_run("Command: ").bold = True
                    cmd_run = p.add_run(entry["command"] or "")
                    cmd_run.font.name = "Courier New"

                    evidence_p = doc.add_paragraph()
                    evidence_run = evidence_p.add_run(_truncate(entry["stdout"] or "(no output captured)"))
                    evidence_run.font.name = "Courier New"
                    evidence_run.font.size = Pt(9)

    doc.add_heading("Appendix: Full Activity Log", level=1)
    if not data["entries"]:
        doc.add_paragraph("No commands logged.")
    else:
        log_table = doc.add_table(rows=1, cols=5)
        log_table.style = "Light Grid Accent 1"
        hdr = log_table.rows[0].cells
        for i, label in enumerate(["#", "Time", "Target", "Tool", "Command"]):
            hdr[i].text = label
        for e in data["entries"]:
            row = log_table.add_row().cells
            row[0].text = str(e["id"])
            row[1].text = e["ts"] or ""
            row[2].text = e["target"] or ""
            row[3].text = e["tool"] or ""
            row[4].text = e["command"] or ""

    doc.save(str(output_path))


def generate_report(db: Database, engagement_row, fmt: str, output_path: str | Path) -> Path:
    data = build_report_data(db, engagement_row)
    output_path = Path(output_path)

    if fmt == "md":
        output_path.write_text(render_markdown(data))
    elif fmt == "json":
        output_path.write_text(render_json(data))
    elif fmt == "docx":
        render_docx(data, output_path)
    else:
        raise ValueError(f"unknown report format: {fmt}")

    return output_path
