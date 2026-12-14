"""Load and validate CVE baselines.

A baseline is plain JSON data, so adding a newly published CVE is a data
change rather than a code change.
"""

from __future__ import annotations

import json
import pathlib
import re
from typing import Any

from .models import Baseline, Requirement

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
RELEASE_RE = re.compile(r"^\d{4}-\d{2}$")

REQUIRED_KEYS = (
    "cve",
    "name",
    "title",
    "component",
    "severity",
    "impact",
    "reboot_required",
    "applicability",
    "requirements",
)


class CatalogError(Exception):
    """A baseline file is missing a field or holds a malformed value."""


def _require(data: dict, key: str, source: str) -> Any:
    if key not in data:
        raise CatalogError(f"{source}: missing required key '{key}'")
    return data[key]


def parse_baseline(data: dict, source: str = "<memory>") -> Baseline:
    missing = [k for k in REQUIRED_KEYS if k not in data]
    if missing:
        raise CatalogError(f"{source}: missing required keys: {', '.join(missing)}")

    cve = str(data["cve"]).strip()
    if not CVE_RE.match(cve):
        raise CatalogError(f"{source}: '{cve}' is not a CVE id (expected CVE-YYYY-NNNN)")

    applicability = data["applicability"]
    if not isinstance(applicability, dict):
        raise CatalogError(f"{source}: applicability must be an object")
    for key in ("os_families", "os_versions"):
        values = applicability.get(key)
        if not isinstance(values, list) or not values:
            raise CatalogError(f"{source}: applicability.{key} must be a non-empty list")

    raw_requirements = data["requirements"]
    if not isinstance(raw_requirements, list) or not raw_requirements:
        raise CatalogError(f"{source}: at least one requirement is required")

    requirements = []
    for index, raw in enumerate(raw_requirements, start=1):
        if not isinstance(raw, dict):
            raise CatalogError(f"{source}: requirement {index} must be an object")
        for key in ("component", "min_release", "label"):
            if not raw.get(key):
                raise CatalogError(f"{source}: requirement {index} is missing '{key}'")
        release = str(raw["min_release"]).strip()
        if not RELEASE_RE.match(release):
            raise CatalogError(
                f"{source}: requirement {index} min_release '{release}' must be YYYY-MM"
            )
        alternatives = raw.get("alternatives") or []
        if not isinstance(alternatives, list):
            raise CatalogError(f"{source}: requirement {index} alternatives must be a list")
        for alt in alternatives:
            if not isinstance(alt, dict) or not alt.get("component"):
                raise CatalogError(f"{source}: requirement {index} has a malformed alternative")
            alt_release = str(alt.get("min_release", "")).strip()
            if not RELEASE_RE.match(alt_release):
                raise CatalogError(
                    f"{source}: requirement {index} alternative min_release "
                    f"'{alt_release}' must be YYYY-MM"
                )
        requirements.append(
            Requirement(
                id=str(raw.get("id") or f"req-{index}"),
                component=str(raw["component"]).strip(),
                min_release=release,
                label=str(raw["label"]).strip(),
                alternatives=alternatives,
            )
        )

    references = data.get("references") or []
    if not isinstance(references, list) or not references:
        raise CatalogError(f"{source}: at least one reference URL is required")

    return Baseline(
        cve=cve,
        name=str(data["name"]).strip(),
        title=str(data["title"]).strip(),
        component=str(data["component"]).strip(),
        severity=str(data["severity"]).strip().lower(),
        impact=str(data["impact"]).strip(),
        reboot_required=bool(data["reboot_required"]),
        applicability=applicability,
        requirements=requirements,
        references=[str(r) for r in references],
        telemetry=[str(t) for t in (data.get("telemetry") or [])],
        notes=[str(n) for n in (data.get("notes") or [])],
    )


def load_baseline(path: pathlib.Path | str) -> Baseline:
    path = pathlib.Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CatalogError(f"{path}: not valid JSON ({exc})") from exc
    return parse_baseline(data, source=str(path))


def load_catalog(directory: pathlib.Path | str) -> list[Baseline]:
    directory = pathlib.Path(directory)
    if not directory.is_dir():
        raise CatalogError(f"{directory}: catalog directory not found")
    files = sorted(directory.glob("*.json"))
    if not files:
        raise CatalogError(f"{directory}: no baseline files (*.json) found")
    baselines = [load_baseline(f) for f in files]
    seen: dict[str, str] = {}
    for baseline in baselines:
        if baseline.cve in seen:
            raise CatalogError(f"duplicate baseline for {baseline.cve}")
        seen[baseline.cve] = baseline.cve
    return baselines
