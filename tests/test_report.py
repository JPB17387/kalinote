import json

import pytest

from kalinote.db import Database
from kalinote.report import build_report_data, generate_report, render_markdown


@pytest.fixture
def populated_db(tmp_path):
    d = Database(tmp_path / "test.db")
    eid = d.create_engagement("acme-corp", "Q3 external pentest")
    entry_id = d.add_entry(
        eid, target="10.0.0.5", tool="nmap", command="nmap -sV 10.0.0.5",
        stdout="22/tcp open ssh\n80/tcp open http", exit_code=0,
    )
    d.add_finding(
        eid, title="Anonymous FTP login", severity="high", host="10.0.0.5",
        note="FTP allows anonymous login with read access to /srv/ftp.",
        remediation="Disable anonymous FTP or restrict to read-only public files.",
        entry_id=entry_id,
    )
    d.add_finding(eid, title="Verbose server banner", severity="info", host="10.0.0.5")
    yield d, eid
    d.close()


def test_build_report_data_shapes(populated_db):
    db, eid = populated_db
    eng = db.get_engagement("acme-corp")
    data = build_report_data(db, eng)
    assert data["name"] == "acme-corp"
    assert len(data["findings"]) == 2
    assert data["severity_counts"]["high"] == 1
    assert data["severity_counts"]["info"] == 1
    assert "10.0.0.5" in data["grouped_findings"]


def test_markdown_report_contains_key_sections(populated_db):
    db, eid = populated_db
    eng = db.get_engagement("acme-corp")
    data = build_report_data(db, eng)
    md = render_markdown(data)
    assert "# Engagement Report: acme-corp" in md
    assert "Anonymous FTP login" in md
    assert "[HIGH]" in md
    assert "Disable anonymous FTP" in md
    assert "Appendix: Full Activity Log" in md
    assert "nmap -sV 10.0.0.5" in md


def test_markdown_report_no_findings(tmp_path):
    db = Database(tmp_path / "empty.db")
    db.create_engagement("empty-eng")
    eng = db.get_engagement("empty-eng")
    data = build_report_data(db, eng)
    md = render_markdown(data)
    assert "No findings have been flagged yet" in md
    db.close()


def test_generate_report_markdown_file(populated_db, tmp_path):
    db, eid = populated_db
    eng = db.get_engagement("acme-corp")
    out = tmp_path / "report.md"
    path = generate_report(db, eng, "md", out)
    assert path.exists()
    content = path.read_text()
    assert "Anonymous FTP login" in content


def test_generate_report_json_file(populated_db, tmp_path):
    db, eid = populated_db
    eng = db.get_engagement("acme-corp")
    out = tmp_path / "report.json"
    path = generate_report(db, eng, "json", out)
    data = json.loads(path.read_text())
    assert data["name"] == "acme-corp"
    assert len(data["findings"]) == 2
    assert data["findings"][0]["severity"] == "high"  # sorted first


def test_generate_report_docx_file(populated_db, tmp_path):
    db, eid = populated_db
    eng = db.get_engagement("acme-corp")
    out = tmp_path / "report.docx"
    path = generate_report(db, eng, "docx", out)
    assert path.exists()

    # Reopen and sanity-check contents made it into the document
    from docx import Document

    doc = Document(str(path))
    full_text = "\n".join(p.text for p in doc.paragraphs)
    full_text += "\n".join(
        cell.text for table in doc.tables for row in table.rows for cell in row.cells
    )
    assert "Anonymous FTP login" in full_text or any(
        "Anonymous FTP login" in h.text for h in doc.paragraphs
    )
    assert "acme-corp" in doc.paragraphs[0].text


def test_evidence_is_truncated_when_long(tmp_path):
    db = Database(tmp_path / "t.db")
    eid = db.create_engagement("big-eng")
    entry_id = db.add_entry(eid, target="h1", tool="nmap", command="nmap h1", stdout="A" * 5000)
    db.add_finding(eid, title="big finding", severity="low", host="h1", entry_id=entry_id)
    eng = db.get_engagement("big-eng")
    data = build_report_data(db, eng)
    md = render_markdown(data)
    assert "truncated" in md
    db.close()
