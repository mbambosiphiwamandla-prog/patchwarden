"""Patch verdicts: decide, per host and per baseline, whether the closing
update is installed and actually active.

The tool answers three questions in order, and stops at the first one it
cannot answer from evidence:

1. Does this baseline apply to this host?
2. Is the required update recorded as installed?
3. Was the server rebooted after that update, so the patch is live?
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from .models import (
    STATE_NOT_APPLICABLE,
    STATE_PATCHED,
    STATE_PENDING_REBOOT,
    STATE_UNKNOWN,
    STATE_VULNERABLE,
    Baseline,
    Host,
    HostVerdict,
    Requirement,
)


def applicability(host: Host, baseline: Baseline) -> tuple[Optional[bool], str]:
    """True when in scope, False when out of scope, None when unknowable."""
    app = baseline.applicability
    families = [str(f).lower() for f in app.get("os_families", [])]
    if host.os_family not in families:
        return False, f"OS family '{host.os_family}' is outside this baseline's scope"
    versions = [str(v).lower() for v in app.get("os_versions", [])]
    if host.os_version.lower() not in versions:
        return False, f"Windows Server {host.os_version} is outside this baseline's scope"
    roles_any = [str(r).lower() for r in app.get("roles_any", [])]
    if roles_any and not set(roles_any) & set(host.roles):
        return False, "host does not run " + "/".join(roles_any)
    if app.get("requires_aspnet"):
        if host.aspnet_present is False:
            return False, "ASP.NET is not enabled on this host"
        if host.aspnet_present is None:
            return None, "ASP.NET presence is not recorded, so scope cannot be decided"
    return True, ""


def _options(requirement: Requirement) -> list[tuple[str, str]]:
    options = [(requirement.component.lower(), requirement.min_release)]
    for alt in requirement.alternatives:
        options.append((str(alt.get("component", "")).lower(), str(alt.get("min_release", ""))))
    return options


def satisfying_updates(requirement: Requirement, updates: list[dict]) -> list[dict]:
    options = _options(requirement)
    matched = []
    for update in updates:
        component = str(update.get("component", "")).lower()
        release = str(update.get("release", ""))
        for wanted_component, wanted_release in options:
            if component == wanted_component and release and release >= wanted_release:
                matched.append(update)
                break
    return matched


def evaluate_host(
    host: Host, baseline: Baseline, now: Optional[datetime] = None
) -> HostVerdict:
    in_scope, scope_reason = applicability(host, baseline)
    evidence: dict = {
        "applicability": scope_reason or "in scope",
        "updates_recorded": len(host.updates) if host.updates is not None else None,
        "last_reboot": host.last_reboot.isoformat() if host.last_reboot else None,
        "matched_updates": [],
    }

    if in_scope is False:
        return HostVerdict(host, baseline.cve, STATE_NOT_APPLICABLE, [scope_reason], [], evidence)
    if in_scope is None:
        return HostVerdict(host, baseline.cve, STATE_UNKNOWN, [scope_reason], [], evidence)
    if host.updates is None:
        reason = "no installed-update inventory was collected for this host"
        return HostVerdict(host, baseline.cve, STATE_UNKNOWN, [reason], [], evidence)

    missing: list[str] = []
    matched_all: list[dict] = []
    for requirement in baseline.requirements:
        matched = satisfying_updates(requirement, host.updates)
        if not matched:
            missing.append(requirement.label)
        else:
            matched_all.extend(matched)

    evidence["matched_updates"] = [
        {
            "component": u.get("component", ""),
            "release": u.get("release", ""),
            "title": u.get("title", ""),
            "installed_at": u["installed_at"].isoformat() if u.get("installed_at") else None,
        }
        for u in matched_all
    ]

    if missing:
        reasons = [f"required update not installed: {label}" for label in missing]
        return HostVerdict(host, baseline.cve, STATE_VULNERABLE, reasons, missing, evidence)

    if not baseline.reboot_required:
        return HostVerdict(
            host, baseline.cve, STATE_PATCHED, ["required update installed"], [], evidence
        )

    install_times = [u["installed_at"] for u in matched_all if u.get("installed_at")]
    if not install_times:
        reason = "update is recorded as installed but its install time is missing, so the reboot cannot be confirmed"
        return HostVerdict(host, baseline.cve, STATE_UNKNOWN, [reason], [], evidence)
    if host.last_reboot is None:
        reason = "update is installed but the host's last reboot is not recorded, so the patch is not confirmed active"
        return HostVerdict(host, baseline.cve, STATE_UNKNOWN, [reason], [], evidence)

    latest_install = max(install_times)
    if host.last_reboot < latest_install:
        reason = (
            "update installed "
            f"{latest_install.date().isoformat()} but last reboot was "
            f"{host.last_reboot.date().isoformat()}; the patch is installed but not active"
        )
        return HostVerdict(host, baseline.cve, STATE_PENDING_REBOOT, [reason], [], evidence)

    reason = (
        "required update installed "
        f"{latest_install.date().isoformat()} and rebooted "
        f"{host.last_reboot.date().isoformat()}"
    )
    return HostVerdict(host, baseline.cve, STATE_PATCHED, [reason], [], evidence)


def evaluate_fleet(hosts: list[Host], baselines: list[Baseline]) -> list[HostVerdict]:
    verdicts = []
    for host in hosts:
        for baseline in baselines:
            verdicts.append(evaluate_host(host, baseline))
    return verdicts
