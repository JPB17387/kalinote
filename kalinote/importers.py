"""Import raw output from common Kali tools into structured entries.

Each importer returns a list of dicts with keys matching Database.add_entry's
kwargs (minus engagement_id), so the CLI can just loop and insert.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path


class ImportError_(Exception):
    """Raised when a file can't be parsed as the expected format."""


def import_nmap_xml(path: str | Path) -> list[dict]:
    """Parse an `nmap -oX` XML file into one entry per host."""
    path = Path(path)
    try:
        tree = ET.parse(path)
    except ET.ParseError as e:
        raise ImportError_(f"'{path}' is not valid XML: {e}") from e

    root = tree.getroot()
    if root.tag != "nmaprun":
        raise ImportError_(f"'{path}' does not look like an nmap XML file (root tag is <{root.tag}>)")

    scan_args = root.get("args", "nmap")
    entries = []

    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") == "down":
            continue

        addr_el = host.find("address")
        address = addr_el.get("addr") if addr_el is not None else "unknown"

        hostname_el = host.find("hostnames/hostname")
        hostname = hostname_el.get("name") if hostname_el is not None else None

        lines = []
        ports_el = host.find("ports")
        open_count = 0
        if ports_el is not None:
            for port in ports_el.findall("port"):
                state_el = port.find("state")
                state = state_el.get("state") if state_el is not None else "unknown"
                if state != "open":
                    continue
                open_count += 1
                portid = port.get("portid")
                proto = port.get("protocol")
                service_el = port.find("service")
                service = service_el.get("name") if service_el is not None else ""
                product = service_el.get("product") if service_el is not None else ""
                version = service_el.get("version") if service_el is not None else ""
                svc_desc = " ".join(x for x in [service, product, version] if x)
                lines.append(f"{portid}/{proto}\topen\t{svc_desc}")

        target_label = f"{address}" + (f" ({hostname})" if hostname else "")
        summary = f"Host: {target_label}\nOpen ports: {open_count}\n\n" + "\n".join(lines)

        entries.append(
            {
                "target": address,
                "tool": "nmap",
                "command": scan_args,
                "stdout": summary,
                "stderr": "",
                "exit_code": 0,
                "source": "import",
            }
        )

    if not entries:
        raise ImportError_(f"no live hosts found in '{path}' — nothing to import")

    return entries


_GOBUSTER_LINE_RE = re.compile(r"^(/\S*)\s+\(Status:\s*(\d+)\)(.*)$")


def import_gobuster(path: str | Path, target: str) -> list[dict]:
    """Parse a gobuster dir/vhost/dns text output file into a single entry.

    Also pulls out 'interesting' (2xx/3xx) hits into a summary at the top.
    """
    path = Path(path)
    if not path.exists():
        raise ImportError_(f"file not found: '{path}'")

    raw = path.read_text(errors="replace")
    if not raw.strip():
        raise ImportError_(f"'{path}' is empty")

    interesting = []
    for line in raw.splitlines():
        m = _GOBUSTER_LINE_RE.match(line.strip())
        if m:
            path_hit, status, rest = m.groups()
            if status.startswith(("2", "3")):
                interesting.append(f"{path_hit} -> {status}{rest}")

    summary_lines = []
    if interesting:
        summary_lines.append(f"Interesting hits ({len(interesting)}):")
        summary_lines.extend(f"  {line}" for line in interesting)
        summary_lines.append("")
    summary_lines.append("--- raw output ---")
    summary_lines.append(raw)

    entry = {
        "target": target,
        "tool": "gobuster",
        "command": f"gobuster (imported from {path.name})",
        "stdout": "\n".join(summary_lines),
        "stderr": "",
        "exit_code": 0,
        "source": "import",
    }
    return [entry]


def import_nikto(path: str | Path, target: str) -> list[dict]:
    """Parse a nikto text output file into a single entry.

    Nikto findings are lines starting with '+ '. We pull those into a summary.
    """
    path = Path(path)
    if not path.exists():
        raise ImportError_(f"file not found: '{path}'")

    raw = path.read_text(errors="replace")
    if not raw.strip():
        raise ImportError_(f"'{path}' is empty")

    findings = [line.strip() for line in raw.splitlines() if line.strip().startswith("+")]

    summary_lines = []
    if findings:
        summary_lines.append(f"Nikto findings ({len(findings)}):")
        summary_lines.extend(f"  {line}" for line in findings)
        summary_lines.append("")
    summary_lines.append("--- raw output ---")
    summary_lines.append(raw)

    entry = {
        "target": target,
        "tool": "nikto",
        "command": f"nikto (imported from {path.name})",
        "stdout": "\n".join(summary_lines),
        "stderr": "",
        "exit_code": 0,
        "source": "import",
    }
    return [entry]
