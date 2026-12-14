"""Correlate patch verdicts with detection findings and rank the fleet."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Iterable, Optional

from .models import (
    PRIORITIES,
    STATE_NOT_APPLICABLE,
    STATE_PATCHED,
    STATE_PENDING_REBOOT,
    STATE_RANK,
    STATE_UNKNOWN,
    STATE_VULNERABLE,
    Baseline,
    Finding,
    Host,
    HostTriage,
    HostVerdict,
)
from .verdict import evaluate_fleet

COMPROMISE_RULES = ("PW-HOST-001", "PW-HOST-002", "PW-HOST-003", "PW-HOST-004")
ATTEMPT_RULES = ("PW-REQ-001", "PW-REQ-002", "PW-REQ-003", "PW-REQ-004", "PW-REQ-005")

STALE_AGENT_HOURS = 72

# Windows Server releases that no longer receive security updates.
END_OF_LIFE_VERSIONS = ("2012", "2012 r2")

PATCH_WEIGHT = {
    STATE_VULNERABLE: 35,
    STATE_PENDING_REBOOT: 25,
    STATE_UNKNOWN: 20,
    STATE_PATCHED: 0,
    STATE_NOT_APPLICABLE: 0,
}
CRITICALITY_WEIGHT = {"tier1": 10, "tier2": 5, "tier3": 0}


def _worst(verdicts: Iterable[HostVerdict]) -> str:
    worst = STATE_NOT_APPLICABLE
    for verdict in verdicts:
        if STATE_RANK[verdict.state] > STATE_RANK[worst]:
            worst = verdict.state
    return worst


def score_host(host: Host, state: str, compromise: bool, attempts: bool) -> tuple[int, dict]:
    if state == STATE_NOT_APPLICABLE:
        return 0, {"exposure": 0, "patch_state": 0, "telemetry": 0, "criticality": 0}
    breakdown = {
        "exposure": 40 if host.internet_facing else 15,
        "patch_state": PATCH_WEIGHT.get(state, 0),
        "telemetry": 40 if compromise else (15 if attempts else 0),
        "criticality": CRITICALITY_WEIGHT.get(host.criticality, 0),
    }
    return min(100, sum(breakdown.values())), breakdown


def priority_for(host: Host, state: str, compromise: bool, attempts: bool) -> str:
    if compromise:
        return "P0"
    if state in (STATE_VULNERABLE, STATE_PENDING_REBOOT) and attempts:
        return "P0"
    if state in (STATE_VULNERABLE, STATE_PENDING_REBOOT):
        return "P1"
    if state == STATE_UNKNOWN:
        return "P2"
    if state == STATE_PATCHED and attempts:
        return "P2"
    return "P3"


def actions_for(
    host: Host, state: str, verdicts: list[HostVerdict], compromise: bool, attempts: bool
) -> list[str]:
    actions: list[str] = []
    if compromise:
        actions.append(
            "Treat as compromised: isolate from the network, preserve logs, and hunt for webshells "
            "and unexpected files in the web root"
        )
        actions.append(
            "Rotate ASP.NET machine keys and the application's secrets; patching does not remove "
            "access an attacker already gained"
        )
    if state in (STATE_VULNERABLE, STATE_PENDING_REBOOT):
        labels = []
        for verdict in verdicts:
            if verdict.state in (STATE_VULNERABLE, STATE_PENDING_REBOOT):
                labels.extend(verdict.missing or [])
        if labels:
            actions.append("Install " + "; ".join(dict.fromkeys(labels)))
        if state == STATE_PENDING_REBOOT:
            actions.append("Reboot the server: restarting IIS or recycling the app pool does not activate the patch")
        if host.internet_facing:
            actions.append("Exposed to the internet: raise the edge block or WAF rule while it waits for its patch window")
    if state == STATE_UNKNOWN:
        reasons = []
        for verdict in verdicts:
            if verdict.state == STATE_UNKNOWN:
                reasons.extend(verdict.reasons)
        detail = "; ".join(dict.fromkeys(reasons)) or "inventory evidence is incomplete"
        actions.append(f"Collect the missing evidence before treating this host as safe: {detail}")
    if state == STATE_PATCHED and attempts:
        actions.append("Patch is active, but exploitation was attempted: confirm no compromise predates the patch")
    if host.os_family == "windows-server" and host.os_version.lower() in END_OF_LIFE_VERSIONS:
        actions.append(
            f"Windows Server {host.os_version} is past end of support, so a vendor patch will not ship; "
            "plan migration or isolate the host"
        )
    if state == STATE_NOT_APPLICABLE:
        actions.append("Out of scope for the loaded baselines; no action from this run")
    return actions


def _host_key(name: str) -> str:
    return name.strip().lower()


def triage_fleet(
    hosts: list[Host],
    baselines: list[Baseline],
    findings: list[Finding],
    now: Optional[datetime] = None,
) -> list[HostTriage]:
    verdicts = evaluate_fleet(hosts, baselines)
    by_host: dict[str, list[HostVerdict]] = {}
    for verdict in verdicts:
        by_host.setdefault(_host_key(verdict.host.hostname), []).append(verdict)

    findings_by_host: dict[str, list[Finding]] = {}
    for finding in findings:
        findings_by_host.setdefault(_host_key(finding.host), []).append(finding)

    results: list[HostTriage] = []
    for host in hosts:
        key = _host_key(host.hostname)
        host_verdicts = by_host.get(key, [])
        host_findings = sorted(findings_by_host.get(key, []), key=lambda f: (f.kind, f.rule_id))
        state = _worst(host_verdicts)
        compromise = any(f.rule_id in COMPROMISE_RULES for f in host_findings)
        attempts = any(f.rule_id in ATTEMPT_RULES for f in host_findings)
        score, breakdown = score_host(host, state, compromise, attempts)
        priority = priority_for(host, state, compromise, attempts)

        warnings = list(host.warnings)
        if host.agent_last_seen is not None and now is not None:
            age = now - host.agent_last_seen
            if age > timedelta(hours=STALE_AGENT_HOURS):
                days = age.days
                warnings.append(f"agent last reported {days} days ago; its inventory may be stale")
        if host.managed is False:
            warnings.append("host is not managed by the agent, so its evidence comes from another export")

        results.append(
            HostTriage(
                host=host,
                priority=priority,
                score=score,
                breakdown=breakdown,
                state=state,
                verdicts=host_verdicts,
                findings=host_findings,
                actions=actions_for(host, state, host_verdicts, compromise, attempts),
                warnings=warnings,
            )
        )

    results.sort(key=lambda t: (PRIORITIES.index(t.priority), -t.score, t.host.hostname.lower()))
    return results


def summarise(triages: list[HostTriage], findings: list[Finding]) -> dict:
    counts = {p: 0 for p in PRIORITIES}
    states: dict[str, int] = {}
    in_scope = 0
    verifiable = 0
    for triage in triages:
        counts[triage.priority] += 1
        states[triage.state] = states.get(triage.state, 0) + 1
        if triage.state != STATE_NOT_APPLICABLE:
            in_scope += 1
            if triage.state != STATE_UNKNOWN:
                verifiable += 1
    coverage = round(100 * verifiable / in_scope) if in_scope else 0
    known = {_host_key(t.host.hostname) for t in triages}
    unmatched = [f for f in findings if _host_key(f.host) not in known]
    return {
        "hosts": len(triages),
        "by_priority": counts,
        "by_state": states,
        "in_scope": in_scope,
        "verifiable_share_pct": coverage,
        "findings": len(findings),
        "compromised_hosts": sum(
            1 for t in triages if any(f.rule_id in COMPROMISE_RULES for f in t.findings)
        ),
        "hosts_with_attempts": sum(
            1 for t in triages if any(f.rule_id in ATTEMPT_RULES for f in t.findings)
        ),
        "findings_on_uninventoried_hosts": len(unmatched),
        "uninventoried_hosts": sorted({f.host for f in unmatched}),
    }
