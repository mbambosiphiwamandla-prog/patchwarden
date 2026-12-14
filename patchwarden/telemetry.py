"""Read IIS access logs (W3C extended format) and host event logs (JSON lines).

Nothing here sends a packet. The parsers only read files that already exist.
"""

from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Optional

from .inventory import parse_ts


@dataclass
class RequestRecord:
    ts: datetime
    host: str
    method: str
    uri_stem: str
    uri_query: str
    status: int
    client_ip: str
    user_agent: str
    source: str

    @property
    def uri(self) -> str:
        if self.uri_query and self.uri_query != "-":
            return f"{self.uri_stem}?{self.uri_query}"
        return self.uri_stem


@dataclass
class HostEvent:
    ts: datetime
    host: str
    event: str
    parent: str
    image: str
    path: str
    user: str
    source: str


def _combine(date_value: str, time_value: str) -> Optional[datetime]:
    if not date_value or not time_value:
        return None
    return parse_ts(f"{date_value}T{time_value}Z")


def parse_iis_log(text: str, source: str = "<memory>") -> tuple[list[RequestRecord], list[str]]:
    """Parse a W3C extended IIS log into request records."""
    records: list[RequestRecord] = []
    errors: list[str] = []
    fields: Optional[list[str]] = None

    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#Fields:"):
            fields = stripped.split(":", 1)[1].split()
            continue
        if stripped.startswith("#"):
            continue
        if fields is None:
            errors.append(f"{source}:{number}: data line before #Fields header")
            continue
        values = stripped.split()
        if len(values) != len(fields):
            errors.append(
                f"{source}:{number}: expected {len(fields)} fields, found {len(values)}"
            )
            continue
        row = dict(zip(fields, values))
        ts = _combine(row.get("date", ""), row.get("time", ""))
        if ts is None:
            errors.append(f"{source}:{number}: unreadable date/time")
            continue
        status_raw = row.get("sc-status", "")
        try:
            status = int(status_raw)
        except ValueError:
            status = 0
        host = row.get("s-computername") or row.get("cs-host") or ""
        records.append(
            RequestRecord(
                ts=ts,
                host="" if host == "-" else host,
                method=row.get("cs-method", ""),
                uri_stem=row.get("cs-uri-stem", ""),
                uri_query=row.get("cs-uri-query", ""),
                status=status,
                client_ip=row.get("c-ip", ""),
                user_agent=row.get("cs(User-Agent)", ""),
                source=source,
            )
        )
    return records, errors


def parse_host_events(text: str, source: str = "<memory>") -> tuple[list[HostEvent], list[str]]:
    """Parse JSON-lines host telemetry (process start, image load, file create)."""
    events: list[HostEvent] = []
    errors: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            row = json.loads(stripped)
        except json.JSONDecodeError as exc:
            errors.append(f"{source}:{number}: not valid JSON ({exc})")
            continue
        if not isinstance(row, dict):
            errors.append(f"{source}:{number}: expected a JSON object")
            continue
        ts = parse_ts(row.get("ts"))
        if ts is None:
            errors.append(f"{source}:{number}: missing or invalid ts")
            continue
        host = str(row.get("host") or "").strip()
        if not host:
            errors.append(f"{source}:{number}: missing host")
            continue
        events.append(
            HostEvent(
                ts=ts,
                host=host,
                event=str(row.get("event") or "").strip().lower(),
                parent=str(row.get("parent") or ""),
                image=str(row.get("image") or ""),
                path=str(row.get("path") or ""),
                user=str(row.get("user") or ""),
                source=source,
            )
        )
    return events, errors


def _files(paths: Iterable[pathlib.Path | str]) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for raw in paths:
        path = pathlib.Path(raw)
        if path.is_dir():
            found.extend(sorted(p for p in path.rglob("*") if p.is_file()))
        elif path.is_file():
            found.append(path)
        else:
            raise FileNotFoundError(f"{path}: no such file or directory")
    return found


def load_telemetry(
    paths: Iterable[pathlib.Path | str],
) -> tuple[list[RequestRecord], list[HostEvent], list[str]]:
    """Load every log under the given paths.

    Files ending in .jsonl or .json are host event logs; everything else is
    treated as an IIS W3C access log.
    """
    requests: list[RequestRecord] = []
    events: list[HostEvent] = []
    errors: list[str] = []
    for path in _files(paths):
        if path.name.startswith("."):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix.lower() in (".jsonl", ".json"):
            parsed_events, parsed_errors = parse_host_events(text, source=str(path))
            events.extend(parsed_events)
            errors.extend(parsed_errors)
        else:
            parsed_requests, parsed_errors = parse_iis_log(text, source=str(path))
            requests.extend(parsed_requests)
            errors.extend(parsed_errors)
    return requests, events, errors
