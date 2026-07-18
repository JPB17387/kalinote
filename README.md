# kalinote

An engagement notebook and report generator for pentesters, built for Kali Linux
(but it'll run on any Linux/macOS box with Python 3.9+).

**The problem it solves:** during an engagement your findings end up scattered
across a dozen terminal scrollbacks, some notes in `vi`, maybe a `screen`
spool file — and then reporting means manually stitching all of that back
together by hand. `kalinote` logs what you run as you run it, lets you flag
findings inline without breaking flow, and turns the whole thing into a draft
report (Markdown, DOCX, or JSON) whenever you're ready.

It does not run or replace any scanning tool. It's a thin logging/reporting
layer that sits around the tools you already use (`nmap`, `gobuster`,
`nikto`, or anything else).

---

## Install

```bash
# from the project directory
pip install .

# or, for local development (editable install)
pip install -e ".[dev]"
```

This installs a `kalinote` command on your PATH. Requires Python 3.9+.

Dependencies (installed automatically): `click`, `rich`, `python-docx`.

On Kali, if you hit an "externally managed environment" error from pip, either
use `pipx install .` or add `--break-system-packages` to the install command.

---

## Quickstart

```bash
# 1. Start a new engagement — this also makes it "active" so you don't
#    need to pass --engagement on every subsequent command.
kalinote init acme-corp --description "Q3 2026 external network pentest"

# 2. Run your tools through kalinote instead of directly. Output still
#    streams to your terminal live — it's also captured and logged.
kalinote run --target 10.0.0.5 -- nmap -sV -p- 10.0.0.5
kalinote run --target 10.0.0.5 -- gobuster dir -u http://10.0.0.5 -w /usr/share/wordlists/dirb/common.txt

# 3. Flag a logged entry as a finding as soon as you spot something —
#    no need to switch tools or context.
kalinote flag 2 --severity high \
    --title "Anonymous FTP login allowed" \
    --note "vsftpd 3.0.5 permits anonymous login with read access to /srv/ftp." \
    --remediation "Disable anonymous FTP or restrict it to a read-only public directory."

# 4. Keep going for the rest of the engagement...

# 5. Generate the draft report whenever you're ready.
kalinote report --format docx --output acme-corp-report.docx
```

That last command produces a document with an executive summary table,
findings grouped by host (with your notes, remediation text, and the exact
command + output that proves the finding), and a full appendix of every
command run during the engagement.

---

## Concepts

- **Engagement** — a named container for one assessment. Everything (entries,
  findings) belongs to exactly one engagement, so multiple projects never mix.
- **Entry** — one logged command: what you ran, when, against what target,
  and its full output. Created automatically by `kalinote run`, or in bulk
  by `kalinote import`.
- **Finding** — something worth reporting. Created either by flagging an
  existing entry (`kalinote flag`) so the evidence is attached automatically,
  or standalone (`kalinote finding add`) for things that don't come from a
  single command (e.g. "weak password policy observed during interviews").

---

## Command reference

Run `kalinote --help` or `kalinote <command> --help` at any time — this
section is a summary.

### Engagement management

| Command | Purpose |
|---|---|
| `kalinote init NAME [-d DESCRIPTION]` | Create a new engagement, set it active |
| `kalinote use NAME` | Switch the active engagement |
| `kalinote engagements` | List all engagements (`*` marks the active one) |

Every command below accepts `-e/--engagement NAME` to target a specific
engagement instead of the active one — useful for scripting or CI.

### Logging activity

```bash
kalinote run [--target TARGET] [--tool TOOL] -- <command...>
```

Runs `<command...>`, streams its output live to your terminal exactly as if
you'd run it directly, and logs a new entry once it finishes. If `--target`
is omitted, kalinote makes a best-effort guess (the last non-flag argument).
If `--tool` is omitted, it uses the command's first word.

The double-dash (`--`) is required whenever your command has its own flags,
so kalinote doesn't try to parse them itself:

```bash
kalinote run -- nmap -sV -p 1-1000 10.0.0.5
```

### Flagging findings

```bash
kalinote flag ENTRY_ID --severity {info,low,medium,high,critical} \
    --title "..." [--note "..."] [--remediation "..."] [--host HOST]
```

Turns a previously logged entry into a finding, automatically attaching that
entry's command + output as evidence. `--host` defaults to the entry's target.

```bash
kalinote finding add --host HOST --title "..." --severity SEV \
    [--note "..."] [--remediation "..."]
```

Adds a finding with no linked entry, for things observed outside a specific
tool run.

### Importing existing tool output

If you already have output files from a previous run (or ran a tool outside
kalinote), import them directly instead of retyping everything:

```bash
kalinote import nmap scan.xml              # from `nmap -oX scan.xml ...`
kalinote import gobuster dirs.txt --target http://10.0.0.5
kalinote import nikto nikto-out.txt --target http://10.0.0.5
```

- **nmap**: creates one entry per live host, listing only open ports/services.
  Hosts reported as down are skipped.
- **gobuster**: creates one entry; pulls 2xx/3xx hits into a summary at the
  top, keeps the full raw output below.
- **nikto**: creates one entry; pulls `+`-prefixed finding lines into a
  summary at the top, keeps the full raw output below.

### Reviewing what's logged

```bash
kalinote list [--host HOST] [--findings-only]
kalinote hosts
kalinote show ENTRY_ID
```

### Generating a report

```bash
kalinote report [--format {md,docx,json}] [--output PATH]
```

Defaults to Markdown, written to `<engagement-name>-report.md` in the current
directory. The report includes:

1. An executive summary (finding counts by severity).
2. Findings grouped by host, ordered critical → info, each with your notes,
   remediation, and the linked evidence (command + output, truncated to 2000
   characters to keep the report readable).
3. A full appendix table of every command run during the engagement, for
   auditability.

`--format json` gives you the same data as structured JSON, if you want to
pipe it into another tool or your own report template.

---

## Where data lives

By default, everything is stored in a single SQLite database at
`~/.kalinote/kalinote.db`, and the active-engagement pointer is stored in
`~/.kalinote/state.json`. Use `--db PATH` (before the subcommand) to point at
a different database — handy for keeping engagements on encrypted volumes or
per-client storage:

```bash
kalinote --db /mnt/encrypted/acme.db init acme-corp
kalinote --db /mnt/encrypted/acme.db run -- nmap -sV 10.0.0.5
```

---

## Development

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

The test suite (53 tests) covers the database layer, all three importers
(including malformed/empty/missing-file edge cases), all three report
formats (including a real DOCX round-trip check via `python-docx`), and the
full CLI end-to-end via `click.testing.CliRunner` — including engagement
isolation, error handling for bad entry IDs/severities, and the complete
init → run → flag → report workflow.

```
tests/
├── fixtures/            # sample nmap XML / gobuster / nikto output
├── test_db.py           # storage layer
├── test_importers.py    # nmap/gobuster/nikto parsing
├── test_report.py       # markdown/docx/json rendering
└── test_cli.py          # end-to-end CLI workflows
```

---

## Project layout

```
kalinote/
├── kalinote/
│   ├── cli.py          # click CLI — all commands
│   ├── db.py           # sqlite storage layer
│   ├── importers.py    # nmap/gobuster/nikto parsers
│   └── report.py        # markdown/docx/json report rendering
├── tests/
├── pyproject.toml
├── requirements.txt
└── README.md
```

---

## Roadmap ideas (not built yet)

Things that would extend this cleanly if useful later:

- Importers for `sqlmap`, `hydra`, `wpscan` output.
- A `kalinote export --csv` for spreadsheet-friendly finding tracking.
- Screenshot attachment support (linking image evidence to a finding).
- A `--watch` mode for `run` that live-tails long scans while still
  capturing output.

## License

MIT — see `pyproject.toml`. Use it, modify it, ship it.

---

## Buy me a coffee
Donate some money to support my work.  <br>Thank you! :)
<br>
<br>

>Click the button below to donate:

<a href="https://buymeacoffee.com/paulb_codebreaker" target="_blank">
  <img src="https://cdn.buymeacoffee.com/buttons/default-orange.png" alt="Buy Me A Coffee" height="41" width="174">
</a>
<br>
<br>
<br>

>Or scan this QR Code to donate:

<p align="center" >
  <img src="./public/buy-me-a-coffe-qr-code.png" alt="Centered Logo" width="400" height="400">
</p>