"""Render a triage run as a console table, JSON, SARIF 2.1.0 or HTML."""

from __future__ import annotations

import html
import json
from datetime import datetime
from typing import Optional

from . import __version__
from .detections import RULE_INDEX
from .models import (
    STATE_NOT_APPLICABLE,
    STATE_PATCHED,
    STATE_PENDING_REBOOT,
    STATE_UNKNOWN,
    STATE_VULNERABLE,
    Baseline,
    Finding,
    HostTriage,
)
from .triage import summarise

PATCH_RULES = {
    "PW-PATCH-VULNERABLE": {
        "title": "Required security update is not installed",
        "severity": "critical",
        "level": "error",
    },
    "PW-PATCH-PENDING-REBOOT": {
        "title": "Security update installed but not active until reboot",
        "severity": "high",
        "level": "error",
    },
    "PW-PATCH-UNKNOWN": {
        "title": "Patch state cannot be verified from the available evidence",
        "severity": "medium",
        "level": "warning",
    },
}


def build_report(
    triages: list[HostTriage],
    findings: list[Finding],
    baselines: list[Baseline],
    inventory_meta: dict,
    inventory_path: str,
    catalog_errors: Optional[list[str]] = None,
    telemetry_errors: Optional[list[str]] = None,
    now: Optional[datetime] = None,
) -> dict:
    generated = (now or datetime.now()).isoformat()
    return {
        "tool": "patchwarden",
        "version": __version__,
        "generated_at": generated,
        "inventory": {
            "path": inventory_path,
            "generated_at": inventory_meta.get("generated_at"),
            "source": inventory_meta.get("source"),
        },
        "catalog": [
            {
                "cve": b.cve,
                "name": b.name,
                "title": b.title,
                "severity": b.severity,
                "reboot_required": b.reboot_required,
                "requirements": [r.label for r in b.requirements],
                "references": b.references,
            }
            for b in baselines
        ],
        "summary": summarise(triages, findings),
        "hosts": [
            {
                "hostname": t.host.hostname,
                "priority": t.priority,
                "score": t.score,
                "breakdown": t.breakdown,
                "state": t.state,
                "os": f"{t.host.os_family} {t.host.os_version}".strip(),
                "internet_facing": t.host.internet_facing,
                "criticality": t.host.criticality,
                "verdicts": [
                    {
                        "cve": v.cve,
                        "state": v.state,
                        "reasons": v.reasons,
                        "missing": v.missing,
                        "evidence": v.evidence,
                    }
                    for v in t.verdicts
                ],
                "findings": [
                    {
                        "rule_id": f.rule_id,
                        "title": f.title,
                        "severity": f.severity,
                        "kind": f.kind,
                        "cves": f.cves,
                        "mitre": f.mitre,
                        "count": f.count,
                        "first_seen": f.first_seen,
                        "last_seen": f.last_seen,
                        "samples": f.samples,
                    }
                    for f in t.findings
                ],
                "actions": t.actions,
                "warnings": t.warnings,
            }
            for t in triages
        ],
        "findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity,
                "host": f.host,
                "kind": f.kind,
                "cves": f.cves,
                "mitre": f.mitre,
                "count": f.count,
                "first_seen": f.first_seen,
                "last_seen": f.last_seen,
                "samples": f.samples,
            }
            for f in findings
        ],
        "errors": {
            "catalog": catalog_errors or [],
            "telemetry": telemetry_errors or [],
        },
    }


def _short_state(state: str) -> str:
    return {
        STATE_PATCHED: "patched",
        STATE_VULNERABLE: "vulnerable",
        STATE_PENDING_REBOOT: "reboot-needed",
        STATE_UNKNOWN: "unverified",
        STATE_NOT_APPLICABLE: "out-of-scope",
    }.get(state, state.lower())


def render_console(report: dict) -> str:
    lines: list[str] = []
    summary = report["summary"]
    lines.append(f"PatchWarden {report['version']}")
    lines.append(
        "Catalog: " + ", ".join(b["cve"] for b in report["catalog"]) + "   |   "
        f"Inventory: {report['inventory']['path']} ({summary['hosts']} hosts)"
    )
    lines.append("")
    lines.append("SUMMARY")
    lines.append(
        f"  hosts {summary['hosts']}   in scope {summary['in_scope']}   "
        f"verifiable {summary['verifiable_share_pct']}%"
    )
    by_priority = summary["by_priority"]
    lines.append(
        "  " + "   ".join(f"{p} {by_priority[p]}" for p in ("P0", "P1", "P2", "P3"))
        + f"   compromised {summary['compromised_hosts']}"
        f"   attempts seen {summary['hosts_with_attempts']}"
    )
    lines.append("")
    lines.append(f"{'PRI':<4}{'SCORE':>6}  {'HOST':<18}{'STATE':<15}{'FIND':>5}  EXPOSURE")
    for host in report["hosts"]:
        exposure = "internet" if host["internet_facing"] else "internal"
        lines.append(
            f"{host['priority']:<4}{host['score']:>6}  {host['hostname'][:17]:<18}"
            f"{_short_state(host['state']):<15}{len(host['findings']):>5}  {exposure}"
        )

    urgent = [h for h in report["hosts"] if h["priority"] in ("P0", "P1")]
    if urgent:
        lines.append("")
        lines.append("ACTIONS (P0 and P1 hosts)")
        for host in urgent:
            lines.append(f"  {host['hostname']} ({host['priority']}, score {host['score']})")
            for verdict in host["verdicts"]:
                if verdict["state"] in (STATE_VULNERABLE, STATE_PENDING_REBOOT):
                    lines.append(f"    {verdict['cve']}: {verdict['reasons'][0]}")
            for action in host["actions"]:
                lines.append(f"    - {action}")
            for warning in host["warnings"]:
                lines.append(f"    ! {warning}")

    if summary.get("uninventoried_hosts"):
        lines.append("")
        lines.append(
            "NOT IN THE INVENTORY: "
            + ", ".join(summary["uninventoried_hosts"])
            + " appear in the logs but not in the inventory; their patch state is unknown"
        )

    if report["errors"]["telemetry"]:
        lines.append("")
        lines.append(f"TELEMETRY WARNINGS ({len(report['errors']['telemetry'])})")
        for error in report["errors"]["telemetry"][:5]:
            lines.append(f"  {error}")
    lines.append("")
    lines.append("Verdicts come from the inventory and logs supplied; PatchWarden contacts no host.")
    return "\n".join(lines)


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2)


def render_sarif(report: dict) -> str:
    rules = []
    for rule_id, meta in RULE_INDEX.items():
        rules.append(
            {
                "id": rule_id,
                "name": meta["title"].replace(" ", ""),
                "shortDescription": {"text": meta["title"]},
                "properties": {
                    "severity": meta["severity"],
                    "tags": list(meta["cves"]) + list(meta["mitre"]),
                },
            }
        )
    for rule_id, meta in PATCH_RULES.items():
        rules.append(
            {
                "id": rule_id,
                "name": rule_id.replace("PW-", "").title().replace("-", ""),
                "shortDescription": {"text": meta["title"]},
                "properties": {"severity": meta["severity"], "tags": ["patch-verification"]},
            }
        )

    results = []
    for finding in report["findings"]:
        level = {"critical": "error", "high": "error", "medium": "warning"}.get(
            finding["severity"], "note"
        )
        results.append(
            {
                "ruleId": finding["rule_id"],
                "level": level,
                "message": {
                    "text": f"{finding['title']} on {finding['host']} "
                    f"({finding['count']} events, first {finding['first_seen']}, "
                    f"last {finding['last_seen']})"
                },
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": f"host://{finding['host']}"}}}
                ],
                "properties": {
                    "cves": finding["cves"],
                    "mitre": finding["mitre"],
                    "samples": finding["samples"],
                },
            }
        )

    for host in report["hosts"]:
        for verdict in host["verdicts"]:
            rule_id = {
                STATE_VULNERABLE: "PW-PATCH-VULNERABLE",
                STATE_PENDING_REBOOT: "PW-PATCH-PENDING-REBOOT",
                STATE_UNKNOWN: "PW-PATCH-UNKNOWN",
            }.get(verdict["state"])
            if not rule_id:
                continue
            results.append(
                {
                    "ruleId": rule_id,
                    "level": PATCH_RULES[rule_id]["level"],
                    "message": {
                        "text": f"{verdict['cve']} on {host['hostname']}: "
                        + "; ".join(verdict["reasons"])
                    },
                    "locations": [
                        {"physicalLocation": {"artifactLocation": {"uri": f"host://{host['hostname']}"}}}
                    ],
                    "properties": {
                        "cve": verdict["cve"],
                        "state": verdict["state"],
                        "priority": host["priority"],
                    },
                }
            )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PatchWarden",
                        "version": report["version"],
                        "informationUri": "https://github.com/mbambosiphiwamandla-prog/patchwarden",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


HTML_STYLE = """
:root { color-scheme: light; }
body { font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
       margin: 0; padding: 32px; background: #f6f7f9; color: #1c2430; }
h1 { font-size: 22px; margin: 0 0 4px; }
h2 { font-size: 16px; margin: 32px 0 10px; }
.sub { color: #5a6673; font-size: 13px; margin-bottom: 24px; }
.cards { display: flex; gap: 12px; flex-wrap: wrap; }
.card { background: #fff; border: 1px solid #dfe3e8; border-radius: 8px; padding: 12px 16px; min-width: 110px; }
.card .n { font-size: 22px; font-weight: 600; }
.card .l { font-size: 12px; color: #5a6673; text-transform: uppercase; letter-spacing: .04em; }
table { border-collapse: collapse; width: 100%; background: #fff; border: 1px solid #dfe3e8; border-radius: 8px; overflow: hidden; }
th, td { text-align: left; padding: 8px 10px; font-size: 13px; border-bottom: 1px solid #eef1f4; vertical-align: top; }
th { background: #f0f2f5; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: #5a6673; }
tr:last-child td { border-bottom: none; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; }
.p0 { background: #fde8e8; color: #a11212; }
.p1 { background: #fdf0dc; color: #8a5200; }
.p2 { background: #dce9fb; color: #1c4f8a; }
.p3 { background: #eef1f4; color: #46525f; }
.state-vulnerable { color: #a11212; font-weight: 600; }
.state-reboot-needed { color: #8a5200; font-weight: 600; }
.state-unverified { color: #1c4f8a; font-weight: 600; }
.state-patched { color: #1f6b35; }
.muted { color: #5a6673; }
.host { background: #fff; border: 1px solid #dfe3e8; border-radius: 8px; padding: 14px 16px; margin-bottom: 10px; }
.host h3 { margin: 0 0 6px; font-size: 14px; }
.host ul { margin: 6px 0 0 18px; padding: 0; font-size: 13px; }
.host li { margin: 3px 0; }
code { font-size: 12px; background: #f0f2f5; padding: 1px 5px; border-radius: 4px; }
footer { margin-top: 28px; font-size: 12px; color: #5a6673; }
"""


def render_html(report: dict) -> str:
    summary = report["summary"]
    esc = html.escape
    parts: list[str] = []
    parts.append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
    parts.append("<title>PatchWarden report</title>")
    parts.append(f"<style>{HTML_STYLE}</style></head><body>")
    parts.append("<h1>PatchWarden report</h1>")
    parts.append(
        f"<div class=\"sub\">Generated {esc(report['generated_at'])} &middot; "
        f"inventory {esc(str(report['inventory']['path']))} &middot; "
        f"baselines {esc(', '.join(b['cve'] for b in report['catalog']))}</div>"
    )

    parts.append("<div class=\"cards\">")
    cards = [
        ("hosts", summary["hosts"]),
        ("P0", summary["by_priority"]["P0"]),
        ("P1", summary["by_priority"]["P1"]),
        ("compromised", summary["compromised_hosts"]),
        ("verifiable", f"{summary['verifiable_share_pct']}%"),
    ]
    for label, value in cards:
        parts.append(f"<div class=\"card\"><div class=\"n\">{esc(str(value))}</div>"
                     f"<div class=\"l\">{esc(label)}</div></div>")
    parts.append("</div>")

    parts.append("<h2>Hosts, worst first</h2>")
    parts.append("<table><thead><tr><th>Priority</th><th>Host</th><th>Score</th>"
                 "<th>Patch state</th><th>Detections</th><th>Exposure</th></tr></thead><tbody>")
    for host in report["hosts"]:
        priority = host["priority"].lower()
        state = _short_state(host["state"])
        detections = ", ".join(f["rule_id"] for f in host["findings"]) or "&ndash;"
        parts.append(
            "<tr>"
            f"<td><span class=\"badge {priority}\">{esc(host['priority'])}</span></td>"
            f"<td><strong>{esc(host['hostname'])}</strong><br><span class=\"muted\">"
            f"{esc(host['os'])}</span></td>"
            f"<td>{host['score']}</td>"
            f"<td class=\"state-{esc(state)}\">{esc(state)}</td>"
            f"<td>{detections}</td>"
            f"<td>{'internet' if host['internet_facing'] else 'internal'}</td>"
            "</tr>"
        )
    parts.append("</tbody></table>")

    parts.append("<h2>What to do next</h2>")
    for host in report["hosts"]:
        if host["priority"] not in ("P0", "P1", "P2"):
            continue
        parts.append("<div class=\"host\">")
        parts.append(
            f"<h3><span class=\"badge {host['priority'].lower()}\">{esc(host['priority'])}</span> "
            f"{esc(host['hostname'])} &middot; score {host['score']}</h3>"
        )
        for verdict in host["verdicts"]:
            if verdict["state"] in (STATE_VULNERABLE, STATE_PENDING_REBOOT):
                parts.append(
                    f"<div class=\"muted\">{esc(verdict['cve'])}: "
                    f"{esc('; '.join(verdict['reasons']))}</div>"
                )
        parts.append("<ul>")
        for action in host["actions"]:
            parts.append(f"<li>{esc(action)}</li>")
        parts.append("</ul>")
        if host["findings"]:
            parts.append("<ul>")
            for finding in host["findings"]:
                sample = finding["samples"][0] if finding["samples"] else ""
                parts.append(
                    f"<li><code>{esc(finding['rule_id'])}</code> {esc(finding['title'])} "
                    f"({finding['count']}x, {esc(finding['severity'])})"
                    + (f" &mdash; {esc(sample)}" if sample else "")
                    + "</li>"
                )
            parts.append("</ul>")
        if host["warnings"]:
            parts.append("<ul>")
            for warning in host["warnings"]:
                parts.append(f"<li class=\"muted\">{esc(warning)}</li>")
            parts.append("</ul>")
        parts.append("</div>")

    parts.append(
        "<footer>Verdicts are derived from the inventory and logs supplied. "
        "PatchWarden does not scan, contact or test any host, and its fixtures are synthetic. "
        "Samples are masked: request paths are kept, query strings are redacted.</footer>"
    )
    parts.append("</body></html>")
    return "\n".join(parts)
