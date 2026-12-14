"""Data model shared by the PatchWarden modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

STATE_PATCHED = "PATCHED"
STATE_PENDING_REBOOT = "PENDING_REBOOT"
STATE_VULNERABLE = "VULNERABLE"
STATE_UNKNOWN = "UNKNOWN"
STATE_NOT_APPLICABLE = "NOT_APPLICABLE"

# A higher rank is a worse state. Used to pick the worst state across baselines.
STATE_RANK = {
    STATE_NOT_APPLICABLE: 0,
    STATE_PATCHED: 1,
    STATE_UNKNOWN: 2,
    STATE_PENDING_REBOOT: 3,
    STATE_VULNERABLE: 4,
}

PRIORITIES = ("P0", "P1", "P2", "P3")


@dataclass
class Requirement:
    """One update a host must have for a baseline to count as patched."""

    id: str
    component: str
    min_release: str
    label: str
    # Optional alternative ways to satisfy the requirement, each a dict with
    # "component" and "min_release".
    alternatives: list[dict] = field(default_factory=list)


@dataclass
class Baseline:
    """A CVE baseline: who is affected and what update closes it."""

    cve: str
    name: str
    title: str
    component: str
    severity: str
    impact: str
    reboot_required: bool
    applicability: dict
    requirements: list[Requirement]
    references: list[str]
    telemetry: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class Host:
    """One asset from an inventory export."""

    hostname: str
    os_family: str
    os_version: str
    roles: list[str]
    aspnet_present: Optional[bool]
    aspnet_versions: list[str]
    internet_facing: bool
    criticality: str
    managed: Optional[bool]
    agent_last_seen: Optional[datetime]
    last_reboot: Optional[datetime]
    updates: Optional[list[dict]]
    warnings: list[str] = field(default_factory=list)


@dataclass
class HostVerdict:
    """The patch verdict for one host against one baseline."""

    host: Host
    cve: str
    state: str
    reasons: list[str]
    missing: list[str]
    evidence: dict


@dataclass
class Finding:
    """A detection that fired on a host."""

    rule_id: str
    title: str
    severity: str
    host: str
    kind: str
    cves: list[str]
    mitre: list[str]
    count: int
    first_seen: str
    last_seen: str
    samples: list[str]


@dataclass
class HostTriage:
    """Everything PatchWarden concluded about one host."""

    host: Host
    priority: str
    score: int
    breakdown: dict
    state: str
    verdicts: list[HostVerdict]
    findings: list[Finding]
    actions: list[str]
    warnings: list[str]
