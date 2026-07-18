import pytest

from kalinote.db import Database, KalinoteError


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "test.db")
    yield d
    d.close()


def test_create_and_get_engagement(db):
    eid = db.create_engagement("acme-corp", "Q3 external pentest")
    assert eid > 0
    row = db.get_engagement("acme-corp")
    assert row["name"] == "acme-corp"
    assert row["description"] == "Q3 external pentest"


def test_duplicate_engagement_name_raises(db):
    db.create_engagement("acme-corp")
    with pytest.raises(KalinoteError):
        db.create_engagement("acme-corp")


def test_require_engagement_missing_raises(db):
    with pytest.raises(KalinoteError):
        db.require_engagement("does-not-exist")


def test_list_engagements_isolated(db):
    db.create_engagement("eng-a")
    db.create_engagement("eng-b")
    names = {r["name"] for r in db.list_engagements()}
    assert names == {"eng-a", "eng-b"}


def test_add_and_list_entries(db):
    eid = db.create_engagement("acme")
    e1 = db.add_entry(eid, target="10.0.0.5", tool="nmap", command="nmap -sV 10.0.0.5", stdout="22/tcp open ssh")
    e2 = db.add_entry(eid, target="10.0.0.6", tool="nmap", command="nmap -sV 10.0.0.6", stdout="80/tcp open http")
    entries = db.list_entries(eid)
    assert [e["id"] for e in entries] == [e1, e2]


def test_entries_are_isolated_per_engagement(db):
    a = db.create_engagement("eng-a")
    b = db.create_engagement("eng-b")
    db.add_entry(a, target="10.0.0.1", tool="nmap", command="nmap 10.0.0.1")
    db.add_entry(b, target="10.0.0.2", tool="nmap", command="nmap 10.0.0.2")
    assert len(db.list_entries(a)) == 1
    assert len(db.list_entries(b)) == 1
    assert db.list_entries(a)[0]["target"] == "10.0.0.1"


def test_require_entry_wrong_engagement_raises(db):
    a = db.create_engagement("eng-a")
    b = db.create_engagement("eng-b")
    entry_id = db.add_entry(a, target="x", tool="nmap", command="nmap x")
    with pytest.raises(KalinoteError):
        db.require_entry(entry_id, b)


def test_require_entry_nonexistent_raises(db):
    a = db.create_engagement("eng-a")
    with pytest.raises(KalinoteError):
        db.require_entry(9999, a)


def test_add_finding_and_severity_validation(db):
    eid = db.create_engagement("acme")
    fid = db.add_finding(eid, title="Open FTP", severity="high", host="10.0.0.5")
    assert fid > 0
    with pytest.raises(KalinoteError):
        db.add_finding(eid, title="bad", severity="apocalyptic", host="10.0.0.5")


def test_findings_sorted_by_severity(db):
    eid = db.create_engagement("acme")
    db.add_finding(eid, title="low issue", severity="low", host="h1")
    db.add_finding(eid, title="crit issue", severity="critical", host="h1")
    db.add_finding(eid, title="medium issue", severity="medium", host="h1")
    findings = db.list_findings(eid)
    severities = [f["severity"] for f in findings]
    assert severities == ["critical", "medium", "low"]


def test_list_hosts_combines_entries_and_findings(db):
    eid = db.create_engagement("acme")
    db.add_entry(eid, target="10.0.0.5", tool="nmap", command="nmap 10.0.0.5")
    db.add_finding(eid, title="x", severity="low", host="10.0.0.9")
    hosts = db.list_hosts(eid)
    assert hosts == ["10.0.0.5", "10.0.0.9"]


def test_finding_can_exist_without_entry(db):
    eid = db.create_engagement("acme")
    fid = db.add_finding(eid, title="Weak password policy", severity="medium", host="10.0.0.5", entry_id=None)
    findings = db.list_findings(eid)
    assert findings[0]["id"] == fid
    assert findings[0]["entry_id"] is None
