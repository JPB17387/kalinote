import json
import os
import sys

import pytest
from click.testing import CliRunner

from kalinote.cli import main


@pytest.fixture
def runner(tmp_path, monkeypatch):
    # Isolate the ~/.kalinote state file per test so tests don't clobber each other
    monkeypatch.setattr("kalinote.cli.STATE_FILE", tmp_path / "state.json")
    db_path = str(tmp_path / "kalinote.db")
    r = CliRunner()

    def invoke(args, **kwargs):
        return r.invoke(main, ["--db", db_path] + args, **kwargs)

    return invoke


def test_help_lists_import_once_not_imp(runner):
    result = runner(["--help"])
    assert result.exit_code == 0
    assert "import " in result.output
    assert "\n  imp " not in result.output


def test_init_creates_engagement(runner):
    result = runner(["init", "acme", "--description", "test eng"])
    assert result.exit_code == 0
    assert "created engagement" in result.output

    result = runner(["engagements"])
    assert result.exit_code == 0
    assert "acme" in result.output


def test_init_duplicate_name_fails_gracefully(runner):
    runner(["init", "acme"])
    result = runner(["init", "acme"])
    assert result.exit_code == 1
    assert "already exists" in result.output


def test_use_sets_active_engagement(runner):
    runner(["init", "acme"])
    runner(["init", "beta"])
    result = runner(["use", "beta"])
    assert result.exit_code == 0

    # a command with no --engagement should now operate against 'beta'
    result = runner(["list"])
    assert result.exit_code == 0
    assert "beta" in result.output


def test_run_logs_a_command(runner):
    runner(["init", "acme"])
    result = runner(["run", "--target", "10.0.0.5", "--", sys.executable, "-c", "print('hello world')"])
    assert result.exit_code == 0
    assert "logged as entry #1" in result.output
    assert "hello world" in result.output


def test_run_with_failing_command_still_logs(runner):
    runner(["init", "acme"])
    result = runner(["run", "--", sys.executable, "-c", "import sys; sys.exit(3)"])
    assert result.exit_code == 0  # kalinote itself doesn't crash
    assert "exit code 3" in result.output or "non-zero" in result.output


def test_run_with_nonexistent_binary_errors_cleanly(runner):
    runner(["init", "acme"])
    result = runner(["run", "--", "this-binary-does-not-exist-xyz"])
    assert result.exit_code == 1
    assert "error" in result.output.lower()


def test_run_without_engagement_errors(runner):
    result = runner(["run", "--", sys.executable, "-c", "print(1)"])
    assert result.exit_code == 1
    assert "no engagement specified" in result.output


def test_flag_creates_finding(runner):
    runner(["init", "acme"])
    runner(["run", "--target", "10.0.0.5", "--", sys.executable, "-c", "print('open port 21 ftp')"])
    result = runner(["flag", "1", "--severity", "high", "--title", "Anonymous FTP login"])
    assert result.exit_code == 0
    assert "finding #1 recorded" in result.output

    result = runner(["list", "--findings-only"])
    assert "Anonymous FTP login" in result.output
    assert "high" in result.output


def test_flag_nonexistent_entry_errors(runner):
    runner(["init", "acme"])
    result = runner(["flag", "999", "--severity", "high", "--title", "x"])
    assert result.exit_code == 1
    assert "no entry #999" in result.output


def test_flag_invalid_severity_errors(runner):
    runner(["init", "acme"])
    runner(["run", "--", sys.executable, "-c", "print(1)"])
    result = runner(["flag", "1", "--severity", "apocalyptic", "--title", "x"])
    assert result.exit_code != 0


def test_manual_finding_add(runner):
    runner(["init", "acme"])
    result = runner(
        ["finding", "add", "--host", "10.0.0.5", "--title", "Weak password policy", "--severity", "medium"]
    )
    assert result.exit_code == 0
    assert "finding #1 recorded" in result.output


def test_engagement_isolation_in_cli(runner):
    runner(["init", "eng-a"])
    runner(["run", "-e", "eng-a", "--", sys.executable, "-c", "print('a')"])
    runner(["init", "eng-b"])
    runner(["run", "-e", "eng-b", "--", sys.executable, "-c", "print('b')"])

    result_a = runner(["list", "-e", "eng-a"])
    result_b = runner(["list", "-e", "eng-b"])
    assert "eng-a" in result_a.output
    assert "eng-b" in result_b.output


def test_hosts_command(runner):
    runner(["init", "acme"])
    runner(["run", "--target", "10.0.0.5", "--", sys.executable, "-c", "print(1)"])
    runner(["run", "--target", "10.0.0.6", "--", sys.executable, "-c", "print(1)"])
    result = runner(["hosts"])
    assert "10.0.0.5" in result.output
    assert "10.0.0.6" in result.output


def test_show_command(runner):
    runner(["init", "acme"])
    runner(["run", "--target", "10.0.0.5", "--", sys.executable, "-c", "print('secret output')"])
    result = runner(["show", "1"])
    assert result.exit_code == 0
    assert "secret output" in result.output


def test_import_nmap_via_cli(runner):
    fixtures = os.path.join(os.path.dirname(__file__), "fixtures")
    runner(["init", "acme"])
    result = runner(["import", "nmap", os.path.join(fixtures, "sample_nmap.xml")])
    assert result.exit_code == 0
    assert "imported 2 host(s)" in result.output

    result = runner(["hosts"])
    assert "10.0.0.5" in result.output
    assert "10.0.0.6" in result.output


def test_import_gobuster_via_cli(runner):
    fixtures = os.path.join(os.path.dirname(__file__), "fixtures")
    runner(["init", "acme"])
    result = runner(
        ["import", "gobuster", os.path.join(fixtures, "sample_gobuster.txt"), "--target", "http://10.0.0.5"]
    )
    assert result.exit_code == 0
    assert "imported gobuster output" in result.output


def test_import_nikto_via_cli(runner):
    fixtures = os.path.join(os.path.dirname(__file__), "fixtures")
    runner(["init", "acme"])
    result = runner(
        ["import", "nikto", os.path.join(fixtures, "sample_nikto.txt"), "--target", "http://10.0.0.5"]
    )
    assert result.exit_code == 0
    assert "imported nikto output" in result.output


def test_import_missing_file_errors(runner):
    runner(["init", "acme"])
    result = runner(["import", "nmap", "/nonexistent/path.xml"])
    assert result.exit_code != 0


def test_full_workflow_report_md(runner, tmp_path):
    fixtures = os.path.join(os.path.dirname(__file__), "fixtures")
    runner(["init", "acme", "--description", "full workflow test"])
    runner(["import", "nmap", os.path.join(fixtures, "sample_nmap.xml")])
    runner(["flag", "1", "--severity", "critical", "--title", "Exposed MySQL", "--note", "MySQL reachable from internet"])

    out_path = str(tmp_path / "out.md")
    result = runner(["report", "--format", "md", "--output", out_path])
    assert result.exit_code == 0
    assert os.path.exists(out_path)
    content = open(out_path).read()
    assert "Exposed MySQL" in content
    assert "acme" in content


def test_full_workflow_report_docx(runner, tmp_path):
    fixtures = os.path.join(os.path.dirname(__file__), "fixtures")
    runner(["init", "acme"])
    runner(["import", "nmap", os.path.join(fixtures, "sample_nmap.xml")])
    runner(["flag", "1", "--severity", "high", "--title", "Open SSH", "--host", "10.0.0.5"])

    out_path = str(tmp_path / "out.docx")
    result = runner(["report", "--format", "docx", "--output", out_path])
    assert result.exit_code == 0
    assert os.path.exists(out_path)


def test_full_workflow_report_json(runner, tmp_path):
    runner(["init", "acme"])
    runner(["finding", "add", "--host", "h1", "--title", "x", "--severity", "low"])
    out_path = str(tmp_path / "out.json")
    result = runner(["report", "--format", "json", "--output", out_path])
    assert result.exit_code == 0
    data = json.loads(open(out_path).read())
    assert data["findings"][0]["title"] == "x"


def test_report_default_output_path(runner, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    runner(["init", "acme"])
    result = runner(["report"])
    assert result.exit_code == 0
    assert os.path.exists(tmp_path / "acme-report.md")
