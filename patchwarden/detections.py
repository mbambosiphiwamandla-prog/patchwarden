"""Detection rules for the two December 2026 IIS/ASP.NET vulnerabilities.

Rules look for exploitation *attempts* and post-exploitation *evidence* in
logs the defender already holds. They never build a request and never touch
a server, so they are safe to run against a live fleet's exports.

Samples in findings are masked: the request path is kept, the query string
is replaced, so a report never reproduces a payload.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Callable, Optional

from .models import Finding
from .telemetry import HostEvent, RequestRecord

TRAVERSAL_MARKERS = ("..%2f", "%2e%2e", "/..?", "..\\", "%252e")
CODE_MARKERS = ("microsoft.visualbasic", "<%", "%3c%25", "vbcodeprovider", "compileassemblyfromsource")
COOKIELESS_MARKERS = ("(x(",)
SHELL_BINARIES = ("cmd.exe", "powershell.exe", "pwsh.exe", "certutil.exe", "bitsadmin.exe", "whoami.exe", "net.exe", "net1.exe")
COMPILER_BINARIES = ("vbc.exe", "csc.exe")
WEB_EXTENSIONS = (".aspx", ".ashx", ".asmx", ".asax", ".asp", ".config")

MAX_SAMPLES = 3


def _basename(value: str) -> str:
    text = value.replace("/", "\\")
    return text.rsplit("\\", 1)[-1].lower()


def _match_cookieless(record: RequestRecord) -> Optional[str]:
    uri = record.uri.lower()
    if any(marker in uri for marker in COOKIELESS_MARKERS):
        return "cookieless session marker in URI"
    return None


def _match_traversal(record: RequestRecord) -> Optional[str]:
    uri = record.uri.lower()
    if any(marker in uri for marker in TRAVERSAL_MARKERS):
        return "path traversal sequence in URI"
    return None


def _match_webresource(record: RequestRecord) -> Optional[str]:
    if "webresource.axd" in record.uri.lower() and record.status >= 500:
        return "WebResource.axd request returned a server error"
    return None


def _match_code_fragment(record: RequestRecord) -> Optional[str]:
    uri = record.uri.lower()
    if any(marker in uri for marker in CODE_MARKERS):
        return "inline code fragment in URI"
    return None


REQUEST_RULES: list[dict] = [
    {
        "id": "PW-REQ-001",
        "title": "Cookieless session marker in request path",
        "severity": "high",
        "cves": ["CVE-2026-105519"],
        "mitre": ["T1190"],
        "match": _match_cookieless,
    },
    {
        "id": "PW-REQ-002",
        "title": "Path traversal sequence in request path",
        "severity": "high",
        "cves": ["CVE-2026-105519", "CVE-2026-142748"],
        "mitre": ["T1190"],
        "match": _match_traversal,
    },
    {
        "id": "PW-REQ-003",
        "title": "WebResource.axd request returning a server error",
        "severity": "medium",
        "cves": ["CVE-2026-105519"],
        "mitre": ["T1190"],
        "match": _match_webresource,
    },
    {
        "id": "PW-REQ-004",
        "title": "Inline code fragment in request path",
        "severity": "critical",
        "cves": ["CVE-2026-142748"],
        "mitre": ["T1190", "T1059"],
        "match": _match_code_fragment,
    },
]

HOST_RULES: list[dict] = [
    {
        "id": "PW-HOST-001",
        "title": "Web worker started a compiler process",
        "severity": "critical",
        "cves": ["CVE-2026-142748"],
        "mitre": ["T1190", "T1059"],
    },
    {
        "id": "PW-HOST-002",
        "title": "Web worker loaded a compiled page assembly",
        "severity": "high",
        "cves": ["CVE-2026-142748"],
        "mitre": ["T1190"],
    },
    {
        "id": "PW-HOST-003",
        "title": "Web worker started a shell or reconnaissance binary",
        "severity": "critical",
        "cves": [],
        "mitre": ["T1505.003", "T1059"],
    },
    {
        "id": "PW-HOST-004",
        "title": "Executable file created in the web root",
        "severity": "critical",
        "cves": [],
        "mitre": ["T1505.003"],
    },
]

RULE_INDEX: dict[str, dict] = {r["id"]: r for r in REQUEST_RULES + HOST_RULES}
RULE_INDEX["PW-REQ-005"] = {
    "id": "PW-REQ-005",
    "title": "Burst of server errors on one host",
    "severity": "medium",
    "cves": ["CVE-2026-105519", "CVE-2026-142748"],
    "mitre": ["T1190"],
}


def _mask_request(record: RequestRecord) -> str:
    stem = record.uri_stem[:120]
    suffix = " [query redacted]" if record.uri_query and record.uri_query != "-" else ""
    return f"{record.method} {stem}{suffix} (status {record.status})"


def _mask_event(event: HostEvent) -> str:
    if event.event == "file_create":
        name = event.path.replace("/", "\\").rsplit("\\", 1)[-1]
        return f"file created: {name}"
    image = _basename(event.image) or event.image
    parent = _basename(event.parent)
    if parent:
        return f"{event.event}: {image} (parent {parent})"
    return f"{event.event}: {image}"


def _aggregate(
    rule: dict, hits: list[tuple[str, object]], mask: Callable[[object], str]
) -> list[Finding]:
    grouped: dict[str, list[object]] = defaultdict(list)
    for host, item in hits:
        grouped[host].append(item)
    findings = []
    for host, items in grouped.items():
        items.sort(key=lambda i: i.ts)  # type: ignore[attr-defined]
        samples = [mask(item) for item in items[:MAX_SAMPLES]]
        findings.append(
            Finding(
                rule_id=rule["id"],
                title=rule["title"],
                severity=rule["severity"],
                host=host,
                kind="request" if rule["id"].startswith("PW-REQ") else "host",
                cves=list(rule["cves"]),
                mitre=list(rule["mitre"]),
                count=len(items),
                first_seen=items[0].ts.isoformat(),  # type: ignore[attr-defined]
                last_seen=items[-1].ts.isoformat(),  # type: ignore[attr-defined]
                samples=samples,
            )
        )
    return findings


def detect_requests(records: list[RequestRecord]) -> list[Finding]:
    findings: list[Finding] = []
    for rule in REQUEST_RULES:
        hits = []
        for record in records:
            if not record.host:
                continue
            if rule["match"](record):  # type: ignore[index]
                hits.append((record.host, record))
        findings.extend(_aggregate(rule, hits, _mask_request))
    return findings


def detect_host_events(events: list[HostEvent]) -> list[Finding]:
    buckets: dict[str, list[HostEvent]] = {rule["id"]: [] for rule in HOST_RULES}

    for event in events:
        image = _basename(event.image)
        parent = _basename(event.parent)
        if event.event == "process_start" and parent == "w3wp.exe":
            if image in COMPILER_BINARIES:
                buckets["PW-HOST-001"].append(event)
            elif image in SHELL_BINARIES:
                buckets["PW-HOST-003"].append(event)
        if event.event == "image_load" and _basename(event.parent) == "w3wp.exe":
            if image.startswith("app_web_") and image.endswith(".dll"):
                buckets["PW-HOST-002"].append(event)
        if event.event == "file_create":
            path = event.path.replace("/", "\\").lower()
            if "\\inetpub\\wwwroot\\" in path and path.endswith(WEB_EXTENSIONS):
                buckets["PW-HOST-004"].append(event)

    findings: list[Finding] = []
    for rule in HOST_RULES:
        hits = [(event.host, event) for event in buckets[rule["id"]]]
        findings.extend(_aggregate(rule, hits, _mask_event))
    return findings


def detect_error_burst(
    records: list[RequestRecord], window_minutes: int = 5, threshold: int = 5
) -> list[Finding]:
    """Flag hosts whose 5xx rate suggests crash-based probing."""
    by_host: dict[str, list[RequestRecord]] = defaultdict(list)
    for record in records:
        if record.status >= 500 and record.host:
            by_host[record.host].append(record)

    findings = []
    for host, items in by_host.items():
        items.sort(key=lambda r: r.ts)
        # Two-pointer sweep: the log can hold millions of lines, so the window
        # is found in one pass rather than by re-scanning from every record.
        best_start = best_end = 0
        start = 0
        for end in range(len(items)):
            while (items[end].ts - items[start].ts).total_seconds() > window_minutes * 60:
                start += 1
            if end - start + 1 > best_end - best_start + 1:
                best_start, best_end = start, end
        best = items[best_start : best_end + 1]
        if len(best) >= threshold:
            rule = RULE_INDEX["PW-REQ-005"]
            findings.append(
                Finding(
                    rule_id=rule["id"],
                    title=rule["title"],
                    severity=rule["severity"],
                    host=host,
                    kind="request",
                    cves=list(rule["cves"]),
                    mitre=list(rule["mitre"]),
                    count=len(best),
                    first_seen=best[0].ts.isoformat(),
                    last_seen=best[-1].ts.isoformat(),
                    samples=[_mask_request(r) for r in best[:MAX_SAMPLES]],
                )
            )
    return findings


def detect_all(records: list[RequestRecord], events: list[HostEvent]) -> list[Finding]:
    findings = detect_requests(records) + detect_host_events(events) + detect_error_burst(records)
    findings.sort(key=lambda f: (f.host, f.rule_id))
    return findings
