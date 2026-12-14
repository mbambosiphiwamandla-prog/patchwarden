"""Command line interface for PatchWarden."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from datetime import datetime
from typing import Optional

from . import __version__
from .catalog import CatalogError, load_catalog
from .detections import detect_all
from .inventory import InventoryError, load_inventory, parse_ts
from .models import PRIORITIES, STATE_PENDING_REBOOT, STATE_UNKNOWN, STATE_VULNERABLE
from .report import build_report, render_console, render_html, render_json, render_sarif
from .telemetry import load_telemetry
from .triage import triage_fleet
from .verdict import evaluate_fleet

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_CATALOG = ROOT / "catalog"
DEFAULT_FIXTURES = ROOT / "fixtures"


def _load(args):
    catalog_dir = pathlib.Path(args.catalog)
    baselines = load_catalog(catalog_dir)
    if args.cve:
        wanted = {c.upper() for c in args.cve}
        baselines = [b for b in baselines if b.cve.upper() in wanted]
        if not baselines:
            raise CatalogError(f"no baseline matches {', '.join(sorted(wanted))}")
    meta, hosts = load_inventory(args.inventory)
    return baselines, meta, hosts


def _now(args, meta) -> Optional[datetime]:
    if args.now:
        parsed = parse_ts(args.now)
        if parsed is None:
            raise ValueError(f"--now '{args.now}' is not a valid ISO timestamp")
        return parsed
    return parse_ts(meta.get("generated_at"))


def cmd_triage(args) -> int:
    baselines, meta, hosts = _load(args)
    requests, events, errors = load_telemetry(args.logs or [])
    findings = detect_all(requests, events)
    triages = triage_fleet(hosts, baselines, findings, now=_now(args, meta))
    report = build_report(
        triages,
        findings,
        baselines,
        meta,
        inventory_path=str(args.inventory),
        telemetry_errors=errors,
        now=_now(args, meta),
    )
    output = {
        "console": render_console,
        "json": render_json,
        "sarif": render_sarif,
        "html": render_html,
    }[args.format](report)
    if args.out:
        pathlib.Path(args.out).write_text(output + "\n", encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(output)
    if args.fail_on:
        threshold = PRIORITIES.index(args.fail_on)
        if any(PRIORITIES.index(h["priority"]) <= threshold for h in report["hosts"]):
            return 1
    return 0


def cmd_verify(args) -> int:
    baselines, meta, hosts = _load(args)
    verdicts = evaluate_fleet(hosts, baselines)
    by_host: dict[str, list] = {}
    for verdict in verdicts:
        by_host.setdefault(verdict.host.hostname, []).append(verdict)

    header = f"{'HOST':<18}" + "".join(f"{b.cve:<22}" for b in baselines)
    print(f"Patch verification against {', '.join(b.cve for b in baselines)}")
    print(header)
    print("-" * len(header))
    for host in hosts:
        row = f"{host.hostname[:17]:<18}"
        for baseline in baselines:
            verdict = next(v for v in by_host[host.hostname] if v.cve == baseline.cve)
            row += f"{verdict.state:<22}"
        print(row)

    print("")
    print("REASONS")
    for host in hosts:
        for verdict in by_host[host.hostname]:
            if verdict.state in (STATE_VULNERABLE, STATE_PENDING_REBOOT, STATE_UNKNOWN):
                print(f"  {host.hostname} {verdict.cve}: {verdict.reasons[0]}")
    if args.fail_on:
        threshold = PRIORITIES.index(args.fail_on)
        triages = triage_fleet(hosts, baselines, [], now=_now(args, meta))
        if any(PRIORITIES.index(t.priority) <= threshold for t in triages):
            return 1
    return 0


def cmd_detect(args) -> int:
    requests, events, errors = load_telemetry(args.logs or [])
    findings = detect_all(requests, events)
    print(f"{'RULE':<12}{'SEVERITY':<10}{'HOST':<18}{'COUNT':>6}  TITLE")
    for finding in findings:
        print(
            f"{finding.rule_id:<12}{finding.severity:<10}{finding.host[:17]:<18}"
            f"{finding.count:>6}  {finding.title}"
        )
    if not findings:
        print("no detections in the supplied logs")
    for error in errors[:10]:
        print(f"warning: {error}", file=sys.stderr)
    return 0


def cmd_catalog(args) -> int:
    baselines = load_catalog(pathlib.Path(args.catalog))
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "cve": b.cve,
                        "name": b.name,
                        "severity": b.severity,
                        "reboot_required": b.reboot_required,
                        "applicability": b.applicability,
                        "requirements": [r.label for r in b.requirements],
                    }
                    for b in baselines
                ],
                indent=2,
            )
        )
        return 0
    for baseline in baselines:
        print(f"{baseline.cve}  {baseline.name}  ({baseline.severity})")
        print(f"  {baseline.title}")
        for requirement in baseline.requirements:
            print(f"  needs: {requirement.label}")
        print(f"  reboot required: {'yes' if baseline.reboot_required else 'no'}")
    print(f"\n{len(baselines)} baselines validated")
    return 0


def cmd_harness(args) -> int:
    fixtures = pathlib.Path(args.fixtures)
    inventory = fixtures / "inventory" / "fleet.json"
    logs = [fixtures / "logs"]
    expected_path = fixtures / "expected" / "fleet_triage.json"

    baselines, meta, hosts = _load(
        argparse.Namespace(
            catalog=args.catalog, inventory=str(inventory), cve=None, now=None
        )
    )
    requests, events, errors = load_telemetry(logs)
    findings = detect_all(requests, events)
    triages = triage_fleet(hosts, baselines, findings, now=parse_ts(meta.get("generated_at")))
    expected = json.loads(expected_path.read_text(encoding="utf-8"))

    print(f"{'HOST':<18}{'PRI':<5}{'STATE':<16}{'RULES':<40}RESULT")
    failures = 0
    for triage in triages:
        want = expected["hosts"].get(triage.host.hostname, {})
        got_rules = sorted(f.rule_id for f in triage.findings)
        want_rules = sorted(want.get("rules", []))
        ok = (
            want
            and triage.priority == want.get("priority")
            and triage.state == want.get("state")
            and got_rules == want_rules
        )
        if not ok:
            failures += 1
        print(
            f"{triage.host.hostname:<18}{triage.priority:<5}{triage.state:<16}"
            f"{','.join(got_rules)[:39]:<40}{'PASS' if ok else 'FAIL'}"
        )
        if not ok and want:
            if triage.priority != want.get("priority"):
                print(f"    priority: expected {want.get('priority')}, got {triage.priority}")
            if triage.state != want.get("state"):
                print(f"    state: expected {want.get('state')}, got {triage.state}")
            if got_rules != want_rules:
                print(f"    rules: expected {want_rules}, got {got_rules}")
        elif not want:
            print("    no expectation recorded for this host")

    summary = expected.get("summary", {})
    if summary:
        counts = {p: sum(1 for t in triages if t.priority == p) for p in PRIORITIES}
        for key, value in summary.items():
            if key == "by_priority":
                if counts != value:
                    failures += 1
                    print(f"SUMMARY by_priority: expected {value}, got {counts}")
            else:
                print(f"SUMMARY {key}: {value}")

    for error in errors:
        print(f"warning: {error}", file=sys.stderr)

    print(f"\n{'PASS' if failures == 0 else 'FAIL'}: {len(triages) - failures}/{len(triages)} hosts matched")
    return 0 if failures == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="patchwarden",
        description=(
            "Patch verification and exploitation triage for Windows/IIS fleets. "
            "Reads inventory and log exports only; never contacts a host."
        ),
    )
    parser.add_argument("--version", action="version", version=f"patchwarden {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    triage = sub.add_parser("triage", help="patch verdicts plus detection correlation, ranked")
    triage.add_argument("--inventory", required=True, help="host inventory JSON export")
    triage.add_argument("--logs", nargs="*", default=[], help="IIS logs and host event logs (files or directories)")
    triage.add_argument("--catalog", default=str(DEFAULT_CATALOG), help="baseline directory")
    triage.add_argument("--cve", action="append", help="only evaluate this CVE (repeatable)")
    triage.add_argument("--format", choices=["console", "json", "sarif", "html"], default="console")
    triage.add_argument("--out", help="write the report to this file")
    triage.add_argument("--fail-on", choices=list(PRIORITIES), help="exit 1 if a host reaches this priority or worse")
    triage.add_argument("--now", help="evaluate inventory age against this ISO timestamp")
    triage.set_defaults(func=cmd_triage)

    verify = sub.add_parser("verify", help="patch verdicts only, no log correlation")
    verify.add_argument("--inventory", required=True)
    verify.add_argument("--catalog", default=str(DEFAULT_CATALOG))
    verify.add_argument("--cve", action="append")
    verify.add_argument("--fail-on", choices=list(PRIORITIES))
    verify.add_argument("--now")
    verify.set_defaults(func=cmd_verify)

    detect = sub.add_parser("detect", help="detection rules only, no inventory")
    detect.add_argument("--logs", nargs="*", required=True)
    detect.set_defaults(func=cmd_detect)

    catalog = sub.add_parser("catalog", help="list and validate the loaded baselines")
    catalog.add_argument("--catalog", default=str(DEFAULT_CATALOG))
    catalog.add_argument("--json", action="store_true")
    catalog.set_defaults(func=cmd_catalog)

    harness = sub.add_parser("harness", help="run the fixture fleet and compare to expected outcomes")
    harness.add_argument("--fixtures", default=str(DEFAULT_FIXTURES))
    harness.add_argument("--catalog", default=str(DEFAULT_CATALOG))
    harness.set_defaults(func=cmd_harness)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (CatalogError, InventoryError, FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
