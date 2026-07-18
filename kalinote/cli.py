"""kalinote CLI.

Run `kalinote --help` for full usage, or see README.md.
"""
from __future__ import annotations

import json
import shlex
import subprocess
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from .db import DEFAULT_DB_PATH, Database, KalinoteError, SEVERITY_ORDER
from .importers import ImportError_, import_gobuster, import_nikto, import_nmap_xml
from .report import generate_report

console = Console()
err_console = Console(stderr=True, style="red")

STATE_FILE = Path.home() / ".kalinote" / "state.json"


def _read_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except json.JSONDecodeError:
            return {}
    return {}


def _write_state(state: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state))


def _resolve_engagement_name(explicit: str | None) -> str:
    if explicit:
        return explicit
    state = _read_state()
    name = state.get("active_engagement")
    if not name:
        raise KalinoteError(
            "no engagement specified and none is active. Pass --engagement NAME, "
            "or run `kalinote use NAME` to set an active engagement."
        )
    return name


@click.group()
@click.option(
    "--db",
    "db_path",
    default=str(DEFAULT_DB_PATH),
    show_default=True,
    help="Path to the kalinote sqlite database.",
)
@click.pass_context
def main(ctx: click.Context, db_path: str):
    """kalinote — an engagement notebook and report generator for pentesters.

    Logs the commands you run, lets you flag findings as you go, and turns
    it all into a draft report when you're done.
    """
    ctx.ensure_object(dict)
    ctx.obj["db_path"] = db_path


def _get_db(ctx) -> Database:
    return Database(ctx.obj["db_path"])


# ---------------------------------------------------------------- engagements

@main.command()
@click.argument("name")
@click.option("--description", "-d", default="", help="Short description of the engagement.")
@click.pass_context
def init(ctx, name: str, description: str):
    """Create a new engagement and make it active."""
    try:
        with _get_db(ctx) as db:
            db.create_engagement(name, description)
    except KalinoteError as e:
        err_console.print(f"error: {e}")
        sys.exit(1)
    state = _read_state()
    state["active_engagement"] = name
    _write_state(state)
    console.print(f"[green]created engagement[/green] '{name}' and set it as active")


@main.command()
@click.argument("name")
def use(name: str):
    """Set the active engagement, so you don't need --engagement on every command."""
    state = _read_state()
    state["active_engagement"] = name
    _write_state(state)
    console.print(f"[green]active engagement set to[/green] '{name}'")


@main.command(name="engagements")
@click.pass_context
def list_engagements(ctx):
    """List all engagements."""
    with _get_db(ctx) as db:
        rows = db.list_engagements()
    if not rows:
        console.print("no engagements yet. Create one with `kalinote init NAME`.")
        return
    active = _read_state().get("active_engagement")
    table = Table()
    table.add_column("")
    table.add_column("Name")
    table.add_column("Description")
    table.add_column("Created")
    for r in rows:
        marker = "*" if r["name"] == active else ""
        table.add_row(marker, r["name"], r["description"] or "", r["created_at"])
    console.print(table)


# ---------------------------------------------------------------- run / log

@main.command(context_settings={"ignore_unknown_options": True})
@click.argument("command", nargs=-1, required=True, type=click.UNPROCESSED)
@click.option("--target", "-t", default=None, help="Target host/IP (best-effort guess if omitted).")
@click.option("--tool", default=None, help="Tool name (defaults to the command's first word).")
@click.option("--engagement", "-e", default=None, help="Engagement name (uses active engagement if omitted).")
@click.pass_context
def run(ctx, command, target, tool, engagement):
    """Run a command, show its output live, and log it to the engagement.

    Example: kalinote run -- nmap -sV 10.0.0.5
    """
    argv = list(command)
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        raise click.UsageError("no command given")

    cmd_str = shlex.join(argv)
    inferred_tool = tool or argv[0]
    inferred_target = target or _guess_target(argv)

    try:
        with _get_db(ctx) as db:
            eng_name = _resolve_engagement_name(engagement)
            eng = db.require_engagement(eng_name)

            stdout_chunks = []
            try:
                proc = subprocess.Popen(
                    argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, bufsize=1,
                )
            except FileNotFoundError as e:
                raise KalinoteError(f"could not run '{argv[0]}': {e}") from e

            assert proc.stdout is not None
            for line in proc.stdout:
                sys.stdout.write(line)
                stdout_chunks.append(line)
            exit_code = proc.wait()

            entry_id = db.add_entry(
                eng["id"],
                target=inferred_target,
                tool=inferred_tool,
                command=cmd_str,
                stdout="".join(stdout_chunks),
                stderr="",
                exit_code=exit_code,
                source="manual",
            )
            console.print(f"[cyan]logged as entry #{entry_id}[/cyan] (exit code {exit_code})")
            if exit_code != 0:
                console.print(f"[yellow]note: command exited non-zero ({exit_code})[/yellow]")
    except KalinoteError as e:
        err_console.print(f"error: {e}")
        sys.exit(1)


def _guess_target(argv: list[str]) -> str | None:
    """Best-effort: the last argument that isn't a flag or a flag's value-looking token."""
    candidates = [a for a in argv[1:] if not a.startswith("-")]
    return candidates[-1] if candidates else None


# ---------------------------------------------------------------- findings

@main.command()
@click.argument("entry_id", type=int)
@click.option("--severity", "-s", required=True, type=click.Choice(SEVERITY_ORDER), help="Finding severity.")
@click.option("--title", required=True, help="Short finding title.")
@click.option("--note", default=None, help="Free-text description of the finding.")
@click.option("--remediation", default=None, help="Suggested fix.")
@click.option("--host", default=None, help="Host this finding applies to (defaults to the entry's target).")
@click.option("--engagement", "-e", default=None, help="Engagement name (uses active engagement if omitted).")
@click.pass_context
def flag(ctx, entry_id, severity, title, note, remediation, host, engagement):
    """Turn a logged entry into a finding.

    Example: kalinote flag 3 --severity high --title "Anonymous FTP login"
    """
    try:
        with _get_db(ctx) as db:
            eng_name = _resolve_engagement_name(engagement)
            eng = db.require_engagement(eng_name)
            entry = db.require_entry(entry_id, eng["id"])
            resolved_host = host or entry["target"]
            finding_id = db.add_finding(
                eng["id"],
                title=title,
                severity=severity,
                host=resolved_host,
                note=note,
                remediation=remediation,
                entry_id=entry_id,
            )
            console.print(f"[green]finding #{finding_id} recorded[/green] ({severity}) on {resolved_host or 'unknown host'}")
    except KalinoteError as e:
        err_console.print(f"error: {e}")
        sys.exit(1)


@main.group()
def finding():
    """Manage findings directly (not tied to a logged command)."""


@finding.command(name="add")
@click.option("--host", required=True, help="Host this finding applies to.")
@click.option("--title", required=True, help="Short finding title.")
@click.option("--severity", "-s", required=True, type=click.Choice(SEVERITY_ORDER), help="Finding severity.")
@click.option("--note", default=None, help="Free-text description of the finding.")
@click.option("--remediation", default=None, help="Suggested fix.")
@click.option("--engagement", "-e", default=None, help="Engagement name (uses active engagement if omitted).")
@click.pass_context
def finding_add(ctx, host, title, severity, note, remediation, engagement):
    """Add a manual finding with no linked command output."""
    try:
        with _get_db(ctx) as db:
            eng_name = _resolve_engagement_name(engagement)
            eng = db.require_engagement(eng_name)
            finding_id = db.add_finding(
                eng["id"], title=title, severity=severity, host=host,
                note=note, remediation=remediation, entry_id=None,
            )
            console.print(f"[green]finding #{finding_id} recorded[/green] ({severity}) on {host}")
    except KalinoteError as e:
        err_console.print(f"error: {e}")
        sys.exit(1)


# ---------------------------------------------------------------- listing

@main.command(name="list")
@click.option("--host", default=None, help="Filter by host.")
@click.option("--findings-only", is_flag=True, help="Only show findings, not the raw activity log.")
@click.option("--engagement", "-e", default=None, help="Engagement name (uses active engagement if omitted).")
@click.pass_context
def list_cmd(ctx, host, findings_only, engagement):
    """List logged entries and findings for an engagement."""
    try:
        with _get_db(ctx) as db:
            eng_name = _resolve_engagement_name(engagement)
            eng = db.require_engagement(eng_name)

            findings = db.list_findings(eng["id"], host=host)
            table = Table(title=f"Findings — {eng_name}")
            table.add_column("ID")
            table.add_column("Severity")
            table.add_column("Host")
            table.add_column("Title")
            for f in findings:
                table.add_row(str(f["id"]), f["severity"], f["host"] or "", f["title"])
            console.print(table)

            if not findings_only:
                entries = db.list_entries(eng["id"], host=host)
                etable = Table(title=f"Activity log — {eng_name}")
                etable.add_column("ID")
                etable.add_column("Time")
                etable.add_column("Target")
                etable.add_column("Tool")
                etable.add_column("Command")
                for e in entries:
                    etable.add_row(
                        str(e["id"]), e["ts"], e["target"] or "", e["tool"] or "",
                        (e["command"] or "")[:80],
                    )
                console.print(etable)
    except KalinoteError as e:
        err_console.print(f"error: {e}")
        sys.exit(1)


@main.command()
@click.option("--engagement", "-e", default=None, help="Engagement name (uses active engagement if omitted).")
@click.pass_context
def hosts(ctx, engagement):
    """List all hosts touched in an engagement."""
    try:
        with _get_db(ctx) as db:
            eng_name = _resolve_engagement_name(engagement)
            eng = db.require_engagement(eng_name)
            for h in db.list_hosts(eng["id"]):
                console.print(h)
    except KalinoteError as e:
        err_console.print(f"error: {e}")
        sys.exit(1)


@main.command()
@click.argument("entry_id", type=int)
@click.option("--engagement", "-e", default=None, help="Engagement name (uses active engagement if omitted).")
@click.pass_context
def show(ctx, entry_id, engagement):
    """Show the full output of a logged entry."""
    try:
        with _get_db(ctx) as db:
            eng_name = _resolve_engagement_name(engagement)
            eng = db.require_engagement(eng_name)
            entry = db.require_entry(entry_id, eng["id"])
            console.print(f"[bold]#{entry['id']}[/bold] {entry['ts']}")
            console.print(f"target: {entry['target']}  tool: {entry['tool']}")
            console.print(f"command: {entry['command']}")
            console.print(f"exit code: {entry['exit_code']}")
            console.print("--- output ---")
            console.print(entry["stdout"] or "(no output)")
    except KalinoteError as e:
        err_console.print(f"error: {e}")
        sys.exit(1)


# ---------------------------------------------------------------- import

@click.group(name="import")
def imp():
    """Import raw output from common tools (nmap XML, gobuster, nikto)."""


main.add_command(imp)


@imp.command(name="nmap")
@click.argument("file", type=click.Path(exists=True))
@click.option("--engagement", "-e", default=None, help="Engagement name (uses active engagement if omitted).")
@click.pass_context
def import_nmap_cmd(ctx, file, engagement):
    """Import an nmap XML file (nmap -oX). One entry is created per live host."""
    try:
        entries = import_nmap_xml(file)
    except ImportError_ as e:
        err_console.print(f"error: {e}")
        sys.exit(1)
        return

    try:
        with _get_db(ctx) as db:
            eng_name = _resolve_engagement_name(engagement)
            eng = db.require_engagement(eng_name)
            ids = [db.add_entry(eng["id"], **e) for e in entries]
        console.print(f"[green]imported {len(ids)} host(s)[/green] as entries {ids}")
    except KalinoteError as e:
        err_console.print(f"error: {e}")
        sys.exit(1)


@imp.command(name="gobuster")
@click.argument("file", type=click.Path(exists=True))
@click.option("--target", "-t", required=True, help="The host/URL that was scanned.")
@click.option("--engagement", "-e", default=None, help="Engagement name (uses active engagement if omitted).")
@click.pass_context
def import_gobuster_cmd(ctx, file, target, engagement):
    """Import a gobuster output text file."""
    try:
        entries = import_gobuster(file, target)
    except ImportError_ as e:
        err_console.print(f"error: {e}")
        sys.exit(1)
        return

    try:
        with _get_db(ctx) as db:
            eng_name = _resolve_engagement_name(engagement)
            eng = db.require_engagement(eng_name)
            ids = [db.add_entry(eng["id"], **e) for e in entries]
        console.print(f"[green]imported gobuster output[/green] as entry {ids[0]}")
    except KalinoteError as e:
        err_console.print(f"error: {e}")
        sys.exit(1)


@imp.command(name="nikto")
@click.argument("file", type=click.Path(exists=True))
@click.option("--target", "-t", required=True, help="The host/URL that was scanned.")
@click.option("--engagement", "-e", default=None, help="Engagement name (uses active engagement if omitted).")
@click.pass_context
def import_nikto_cmd(ctx, file, target, engagement):
    """Import a nikto output text file."""
    try:
        entries = import_nikto(file, target)
    except ImportError_ as e:
        err_console.print(f"error: {e}")
        sys.exit(1)
        return

    try:
        with _get_db(ctx) as db:
            eng_name = _resolve_engagement_name(engagement)
            eng = db.require_engagement(eng_name)
            ids = [db.add_entry(eng["id"], **e) for e in entries]
        console.print(f"[green]imported nikto output[/green] as entry {ids[0]}")
    except KalinoteError as e:
        err_console.print(f"error: {e}")
        sys.exit(1)


# ---------------------------------------------------------------- report

@main.command()
@click.option(
    "--format", "-f", "fmt", type=click.Choice(["md", "docx", "json"]), default="md", show_default=True,
)
@click.option("--output", "-o", default=None, help="Output file path (defaults to <engagement>-report.<ext>).")
@click.option("--engagement", "-e", default=None, help="Engagement name (uses active engagement if omitted).")
@click.pass_context
def report(ctx, fmt, output, engagement):
    """Generate a draft report from all logged findings."""
    try:
        with _get_db(ctx) as db:
            eng_name = _resolve_engagement_name(engagement)
            eng = db.require_engagement(eng_name)
            out_path = output or f"{eng_name}-report.{fmt}"
            path = generate_report(db, eng, fmt, out_path)
        console.print(f"[green]report written to[/green] {path}")
    except KalinoteError as e:
        err_console.print(f"error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
