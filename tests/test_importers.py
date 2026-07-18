from pathlib import Path

import pytest

from kalinote.importers import ImportError_, import_gobuster, import_nikto, import_nmap_xml

FIXTURES = Path(__file__).parent / "fixtures"


def test_import_nmap_xml_parses_live_hosts_only():
    entries = import_nmap_xml(FIXTURES / "sample_nmap.xml")
    targets = [e["target"] for e in entries]
    assert targets == ["10.0.0.5", "10.0.0.6"]
    assert "10.0.0.7" not in targets  # host was down, should be skipped


def test_import_nmap_xml_extracts_open_ports_only():
    entries = import_nmap_xml(FIXTURES / "sample_nmap.xml")
    host5 = next(e for e in entries if e["target"] == "10.0.0.5")
    assert "22/tcp" in host5["stdout"]
    assert "80/tcp" in host5["stdout"]
    assert "3306/tcp" in host5["stdout"]
    assert "443/tcp" not in host5["stdout"]  # was closed, should be excluded
    assert "Open ports: 3" in host5["stdout"]


def test_import_nmap_xml_captures_command_args():
    entries = import_nmap_xml(FIXTURES / "sample_nmap.xml")
    assert "nmap -sV" in entries[0]["command"]


def test_import_nmap_xml_bad_file(tmp_path):
    bad = tmp_path / "notxml.xml"
    bad.write_text("this is not xml at all {{{")
    with pytest.raises(ImportError_):
        import_nmap_xml(bad)


def test_import_nmap_xml_wrong_root(tmp_path):
    wrong = tmp_path / "wrong.xml"
    wrong.write_text("<somethingelse></somethingelse>")
    with pytest.raises(ImportError_):
        import_nmap_xml(wrong)


def test_import_nmap_xml_all_hosts_down(tmp_path):
    xml = tmp_path / "alldown.xml"
    xml.write_text(
        '<nmaprun args="nmap x"><host><status state="down"/>'
        '<address addr="10.0.0.9"/></host></nmaprun>'
    )
    with pytest.raises(ImportError_):
        import_nmap_xml(xml)


def test_import_gobuster_extracts_interesting_hits():
    entries = import_gobuster(FIXTURES / "sample_gobuster.txt", target="http://10.0.0.5")
    entry = entries[0]
    assert entry["target"] == "http://10.0.0.5"
    assert entry["tool"] == "gobuster"
    assert "Interesting hits" in entry["stdout"]
    assert "/admin" in entry["stdout"]
    assert "/config.php.bak -> 200" in entry["stdout"]
    assert "/server-status" not in entry["stdout"].split("--- raw output ---")[0]  # 403 excluded from summary


def test_import_gobuster_missing_file(tmp_path):
    with pytest.raises(ImportError_):
        import_gobuster(tmp_path / "nope.txt", target="http://x")


def test_import_gobuster_empty_file(tmp_path):
    empty = tmp_path / "empty.txt"
    empty.write_text("")
    with pytest.raises(ImportError_):
        import_gobuster(empty, target="http://x")


def test_import_nikto_extracts_findings():
    entries = import_nikto(FIXTURES / "sample_nikto.txt", target="http://10.0.0.5")
    entry = entries[0]
    assert entry["tool"] == "nikto"
    assert "Nikto findings" in entry["stdout"]
    assert "Backup file found" in entry["stdout"]


def test_import_nikto_missing_file(tmp_path):
    with pytest.raises(ImportError_):
        import_nikto(tmp_path / "nope.txt", target="http://x")
