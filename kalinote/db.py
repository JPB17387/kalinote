"""Storage layer. A tiny sqlite wrapper — no ORM, just clear SQL.

Schema:
    engagements(id, name, description, created_at)
    entries(id, engagement_id, ts, target, tool, command, stdout, stderr, exit_code, source)
    findings(id, engagement_id, entry_id, host, title, severity, note, remediation, ts)
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

DEFAULT_DB_PATH = Path.home() / ".kalinote" / "kalinote.db"

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}

SCHEMA = """
CREATE TABLE IF NOT EXISTS engagements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    description TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL,
    ts TEXT NOT NULL,
    target TEXT,
    tool TEXT,
    command TEXT,
    stdout TEXT,
    stderr TEXT,
    exit_code INTEGER,
    source TEXT NOT NULL DEFAULT 'manual',
    FOREIGN KEY (engagement_id) REFERENCES engagements(id)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL,
    entry_id INTEGER,
    host TEXT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    note TEXT,
    remediation TEXT,
    ts TEXT NOT NULL,
    FOREIGN KEY (engagement_id) REFERENCES engagements(id),
    FOREIGN KEY (entry_id) REFERENCES entries(id)
);

CREATE INDEX IF NOT EXISTS idx_entries_engagement ON entries(engagement_id);
CREATE INDEX IF NOT EXISTS idx_findings_engagement ON findings(engagement_id);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class KalinoteError(Exception):
    """Raised for user-facing errors (bad ids, duplicate names, etc.)."""


class Database:
    def __init__(self, path: Path | str = DEFAULT_DB_PATH):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON;")
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    # ---------------- engagements ----------------

    def create_engagement(self, name: str, description: str = "") -> int:
        try:
            cur = self.conn.execute(
                "INSERT INTO engagements (name, description, created_at) VALUES (?, ?, ?)",
                (name, description, now_iso()),
            )
            self.conn.commit()
            return cur.lastrowid
        except sqlite3.IntegrityError as e:
            raise KalinoteError(f"an engagement named '{name}' already exists") from e

    def get_engagement(self, name: str) -> Optional[sqlite3.Row]:
        cur = self.conn.execute("SELECT * FROM engagements WHERE name = ?", (name,))
        return cur.fetchone()

    def require_engagement(self, name: str) -> sqlite3.Row:
        row = self.get_engagement(name)
        if row is None:
            raise KalinoteError(
                f"no engagement named '{name}'. Run `kalinote init {name}` first, "
                f"or `kalinote engagements` to list existing ones."
            )
        return row

    def list_engagements(self) -> list[sqlite3.Row]:
        cur = self.conn.execute("SELECT * FROM engagements ORDER BY created_at ASC")
        return cur.fetchall()

    # ---------------- entries ----------------

    def add_entry(
        self,
        engagement_id: int,
        target: str | None,
        tool: str | None,
        command: str | None,
        stdout: str = "",
        stderr: str = "",
        exit_code: int | None = None,
        source: str = "manual",
    ) -> int:
        cur = self.conn.execute(
            """INSERT INTO entries
               (engagement_id, ts, target, tool, command, stdout, stderr, exit_code, source)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (engagement_id, now_iso(), target, tool, command, stdout, stderr, exit_code, source),
        )
        self.conn.commit()
        return cur.lastrowid

    def get_entry(self, entry_id: int) -> Optional[sqlite3.Row]:
        cur = self.conn.execute("SELECT * FROM entries WHERE id = ?", (entry_id,))
        return cur.fetchone()

    def require_entry(self, entry_id: int, engagement_id: int) -> sqlite3.Row:
        row = self.get_entry(entry_id)
        if row is None or row["engagement_id"] != engagement_id:
            raise KalinoteError(f"no entry #{entry_id} in this engagement")
        return row

    def list_entries(self, engagement_id: int, host: str | None = None) -> list[sqlite3.Row]:
        if host:
            cur = self.conn.execute(
                "SELECT * FROM entries WHERE engagement_id = ? AND target = ? ORDER BY ts ASC",
                (engagement_id, host),
            )
        else:
            cur = self.conn.execute(
                "SELECT * FROM entries WHERE engagement_id = ? ORDER BY ts ASC", (engagement_id,)
            )
        return cur.fetchall()

    # ---------------- findings ----------------

    def add_finding(
        self,
        engagement_id: int,
        title: str,
        severity: str,
        host: str | None = None,
        note: str | None = None,
        remediation: str | None = None,
        entry_id: int | None = None,
    ) -> int:
        severity = severity.lower()
        if severity not in SEVERITY_RANK:
            raise KalinoteError(
                f"invalid severity '{severity}', must be one of: {', '.join(SEVERITY_ORDER)}"
            )
        cur = self.conn.execute(
            """INSERT INTO findings
               (engagement_id, entry_id, host, title, severity, note, remediation, ts)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (engagement_id, entry_id, host, title, severity, note, remediation, now_iso()),
        )
        self.conn.commit()
        return cur.lastrowid

    def list_findings(self, engagement_id: int, host: str | None = None) -> list[sqlite3.Row]:
        if host:
            cur = self.conn.execute(
                "SELECT * FROM findings WHERE engagement_id = ? AND host = ? ORDER BY ts ASC",
                (engagement_id, host),
            )
        else:
            cur = self.conn.execute(
                "SELECT * FROM findings WHERE engagement_id = ? ORDER BY ts ASC", (engagement_id,)
            )
        rows = cur.fetchall()
        return sorted(rows, key=lambda r: SEVERITY_RANK.get(r["severity"], 99))

    def list_hosts(self, engagement_id: int) -> list[str]:
        cur = self.conn.execute(
            "SELECT DISTINCT target FROM entries WHERE engagement_id = ? AND target IS NOT NULL AND target != ''",
            (engagement_id,),
        )
        entry_hosts = {r["target"] for r in cur.fetchall()}
        cur = self.conn.execute(
            "SELECT DISTINCT host FROM findings WHERE engagement_id = ? AND host IS NOT NULL AND host != ''",
            (engagement_id,),
        )
        finding_hosts = {r["host"] for r in cur.fetchall()}
        return sorted(entry_hosts | finding_hosts)
