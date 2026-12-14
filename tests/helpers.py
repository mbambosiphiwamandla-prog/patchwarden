"""Shared builders for the PatchWarden test suite."""

from __future__ import annotations

import pathlib

from patchwarden.catalog import load_catalog
from patchwarden.inventory import parse_ts
from patchwarden.models import Host
from patchwarden.telemetry import HostEvent, RequestRecord

ROOT = pathlib.Path(__file__).resolve().parent.parent
CATALOG = ROOT / "catalog"
FIXTURES = ROOT / "fixtures"


def baselines():
    return {b.cve: b for b in load_catalog(CATALOG)}


def nemesiis():
    return baselines()["CVE-2026-142748"]


def iis_bypass():
    return baselines()["CVE-2026-105519"]


def host(**overrides) -> Host:
    base = dict(
        hostname="WEB-TEST-01",
        os_family="windows-server",
        os_version="2019",
        roles=["iis"],
        aspnet_present=True,
        aspnet_versions=["4.8"],
        internet_facing=True,
        criticality="tier1",
        managed=True,
        agent_last_seen=parse_ts("2026-12-14T18:00:00Z"),
        last_reboot=parse_ts("2026-12-12T00:00:00Z"),
        updates=[
            {
                "component": "dotnet-framework",
                "release": "2026-12",
                "title": "dotnet dec",
                "installed_at": parse_ts("2026-12-09T00:00:00Z"),
            },
            {
                "component": "windows",
                "release": "2026-12",
                "title": "windows dec",
                "installed_at": parse_ts("2026-12-10T00:00:00Z"),
            },
        ],
    )
    base.update(overrides)
    return Host(**base)


def request(**overrides) -> RequestRecord:
    base = dict(
        ts=parse_ts("2026-12-13T20:00:00Z"),
        host="WEB-TEST-01",
        method="GET",
        uri_stem="/default.aspx",
        uri_query="-",
        status=200,
        client_ip="198.51.100.24",
        user_agent="Mozilla/5.0",
        source="test",
    )
    base.update(overrides)
    return RequestRecord(**base)


def event(**overrides) -> HostEvent:
    base = dict(
        ts=parse_ts("2026-12-13T20:00:00Z"),
        host="WEB-TEST-01",
        event="process_start",
        parent=r"C:\Windows\System32\inetsrv\w3wp.exe",
        image=r"C:\Windows\System32\cmd.exe",
        path="",
        user="IIS APPPOOL\\DefaultAppPool",
        source="test",
    )
    base.update(overrides)
    return HostEvent(**base)
