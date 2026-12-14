"""Read and validate a host inventory export.

The tool never talks to a host. It reads a file that a patch-management,
EDR or CMDB export produced, and treats missing fields as missing evidence
rather than as a clean bill of health.
"""

from __future__ import annotations

import json
import pathlib
from datetime import datetime, timezone
from typing import Any, Optional

from .models import Host

CRITICALITY = ("tier1", "tier2", "tier3")


class InventoryError(Exception):
    """The inventory file cannot be read at all."""


def parse_ts(value: Any) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp, returning None when it is absent or bad."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    if isinstance(value, str):
        return [value] if value else []
    return []


def parse_host(raw: dict, index: int) -> Host:
    warnings: list[str] = []

    hostname = str(raw.get("hostname") or "").strip()
    if not hostname:
        hostname = f"<unnamed-host-{index}>"
        warnings.append("inventory record has no hostname")

    os_family = str(raw.get("os_family") or "").strip().lower()
    if not os_family:
        os_family = "unknown"
        warnings.append("os_family not recorded")

    os_version = str(raw.get("os_version") or "").strip()
    if not os_version:
        os_version = "unknown"
        warnings.append("os_version not recorded")

    roles = [r.lower() for r in _as_list(raw.get("roles"))]

    aspnet_raw = raw.get("aspnet")
    aspnet_present: Optional[bool] = None
    aspnet_versions: list[str] = []
    if isinstance(aspnet_raw, dict):
        present = aspnet_raw.get("present")
        if isinstance(present, bool):
            aspnet_present = present
        versions = aspnet_raw.get("versions")
        if isinstance(versions, list):
            aspnet_versions = [str(v) for v in versions]
    elif isinstance(aspnet_raw, bool):
        aspnet_present = aspnet_raw

    internet_facing = raw.get("internet_facing")
    if not isinstance(internet_facing, bool):
        internet_facing = False
        warnings.append("internet_facing not recorded; treated as internal")

    criticality = str(raw.get("criticality") or "").strip().lower()
    if criticality not in CRITICALITY:
        if criticality:
            warnings.append(f"unrecognised criticality '{criticality}'; treated as tier3")
        criticality = "tier3"

    managed_raw = raw.get("managed")
    managed: Optional[bool] = managed_raw if isinstance(managed_raw, bool) else None

    agent_last_seen = parse_ts(raw.get("agent_last_seen"))
    if raw.get("agent_last_seen") and agent_last_seen is None:
        warnings.append("agent_last_seen is not a valid timestamp")

    last_reboot = parse_ts(raw.get("last_reboot"))
    if raw.get("last_reboot") and last_reboot is None:
        warnings.append("last_reboot is not a valid timestamp")

    updates: Optional[list[dict]]
    if "updates" not in raw:
        updates = None
        warnings.append("no update inventory collected")
    elif raw["updates"] is None:
        updates = None
        warnings.append("update inventory reported as null")
    elif not isinstance(raw["updates"], list):
        updates = None
        warnings.append("updates is not a list; ignored")
    else:
        updates = []
        for item in raw["updates"]:
            if not isinstance(item, dict):
                warnings.append("update entry is not an object; ignored")
                continue
            entry = {
                "component": str(item.get("component") or "").strip().lower(),
                "version": str(item.get("version") or "").strip(),
                "release": str(item.get("release") or "").strip(),
                "title": str(item.get("title") or "").strip(),
                "installed_at": parse_ts(item.get("installed_at")),
            }
            if not entry["component"] or not entry["release"]:
                warnings.append("update entry without component or release; ignored")
                continue
            updates.append(entry)

    return Host(
        hostname=hostname,
        os_family=os_family,
        os_version=os_version,
        roles=roles,
        aspnet_present=aspnet_present,
        aspnet_versions=aspnet_versions,
        internet_facing=internet_facing,
        criticality=criticality,
        managed=managed,
        agent_last_seen=agent_last_seen,
        last_reboot=last_reboot,
        updates=updates,
        warnings=warnings,
    )


def load_inventory(path: pathlib.Path | str) -> tuple[dict, list[Host]]:
    """Return (metadata, hosts) for an inventory JSON file."""
    path = pathlib.Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise InventoryError(f"{path}: file not found") from exc
    except json.JSONDecodeError as exc:
        raise InventoryError(f"{path}: not valid JSON ({exc})") from exc

    if isinstance(data, list):
        meta: dict = {}
        raw_hosts = data
    elif isinstance(data, dict):
        meta = {k: v for k, v in data.items() if k != "hosts"}
        raw_hosts = data.get("hosts")
        if raw_hosts is None:
            raise InventoryError(f"{path}: object has no 'hosts' list")
    else:
        raise InventoryError(f"{path}: expected an object or a list of hosts")

    if not isinstance(raw_hosts, list):
        raise InventoryError(f"{path}: 'hosts' must be a list")

    hosts = []
    for index, raw in enumerate(raw_hosts, start=1):
        if not isinstance(raw, dict):
            continue
        hosts.append(parse_host(raw, index))
    if not hosts:
        raise InventoryError(f"{path}: no usable host records")
    return meta, hosts
