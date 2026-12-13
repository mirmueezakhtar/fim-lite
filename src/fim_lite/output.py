"""Report formats: text, json (one event per line), syslog."""

from __future__ import annotations

import json
import socket
import time
from urllib.parse import urlparse

from .core import Change, severity

_LEVEL = {"low": 3, "medium": 7, "high": 10}  # suggested Wazuh rule levels
_SYSLOG_SEV = {"low": 5, "medium": 4, "high": 2}  # notice, warning, critical


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def event_dict(change: Change, host: str, critical: list[str]) -> dict:
    sev = severity(change, critical)
    return {
        "timestamp": _now(),
        "host": host,
        "program": "fim-lite",
        "fim_lite": {**change.to_dict(), "severity": sev, "level": _LEVEL[sev]},
    }


def render_text(changes: list[Change], critical: list[str]) -> str:
    if not changes:
        return "no changes"
    lines = []
    for c in changes:
        sev = severity(c, critical)
        tag = {"added": "ADDED   ", "modified": "MODIFIED", "deleted": "DELETED "}[c.event]
        detail = ""
        if c.event == "modified":
            parts = []
            for f in c.changed:
                if f == "sha256":
                    parts.append("content")
                else:
                    parts.append(f"{f} {c.before.get(f)} -> {c.after.get(f)}")
            detail = "  (" + ", ".join(parts) + ")"
        lines.append(f"{tag} [{sev:<6}] {c.path}{detail}")
    counts = {e: sum(1 for c in changes if c.event == e) for e in ("added", "modified", "deleted")}
    lines.append(f"{counts['added']} added, {counts['modified']} modified, {counts['deleted']} deleted")
    return "\n".join(lines)


def render_json_lines(changes: list[Change], host: str, critical: list[str]) -> str:
    """One JSON object per line, ready for Filebeat or a Wazuh <localfile> with log_format json."""
    return "\n".join(json.dumps(event_dict(c, host, critical), sort_keys=True) for c in changes)


def syslog_line(change: Change, host: str, critical: list[str], facility: int = 10) -> str:
    """RFC 5424 message with the JSON event as MSG. Facility 10 = authpriv."""
    sev = severity(change, critical)
    pri = facility * 8 + _SYSLOG_SEV[sev]
    payload = json.dumps(event_dict(change, host, critical)["fim_lite"], sort_keys=True)
    return f"<{pri}>1 {_now()} {host} fim-lite - {change.event} - {payload}"


def send_syslog(lines: list[str], target: str) -> None:
    """target like udp://10.0.0.5:514 or tcp://siem:514."""
    u = urlparse(target if "://" in target else "udp://" + target)
    host, port = u.hostname, u.port or 514
    if not host:
        raise ValueError(f"bad syslog target '{target}'")
    if u.scheme == "tcp":
        with socket.create_connection((host, port), timeout=5) as s:
            for line in lines:
                data = line.encode("utf-8")
                s.sendall(f"{len(data)} ".encode() + data)  # octet counting, RFC 6587
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for line in lines:
                s.sendto(line.encode("utf-8")[:8192], (host, port))
