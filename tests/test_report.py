import json
import unittest

from patchwarden.catalog import load_catalog
from patchwarden.detections import detect_all
from patchwarden.inventory import load_inventory, parse_ts
from patchwarden.report import build_report, render_console, render_html, render_json, render_sarif
from patchwarden.telemetry import load_telemetry
from patchwarden.triage import triage_fleet

from .helpers import CATALOG, FIXTURES


def build():
    baselines = load_catalog(CATALOG)
    meta, hosts = load_inventory(FIXTURES / "inventory" / "fleet.json")
    requests, events, errors = load_telemetry([FIXTURES / "logs"])
    findings = detect_all(requests, events)
    triages = triage_fleet(hosts, baselines, findings, now=parse_ts(meta["generated_at"]))
    return build_report(
        triages,
        findings,
        baselines,
        meta,
        inventory_path="fixtures/inventory/fleet.json",
        telemetry_errors=errors,
        now=parse_ts(meta["generated_at"]),
    )


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = build()

    def test_shape(self):
        self.assertEqual(self.report["tool"], "patchwarden")
        self.assertEqual(len(self.report["hosts"]), 12)
        self.assertEqual(len(self.report["catalog"]), 2)
        self.assertIn("summary", self.report)

    def test_summary_numbers(self):
        summary = self.report["summary"]
        self.assertEqual(summary["by_priority"], {"P0": 2, "P1": 3, "P2": 4, "P3": 3})
        self.assertEqual(summary["compromised_hosts"], 2)

    def test_json_round_trips(self):
        parsed = json.loads(render_json(self.report))
        self.assertEqual(parsed["hosts"][0]["hostname"], "WEB-PRD-01")

    def test_console_has_summary_and_hosts(self):
        text = render_console(self.report)
        self.assertIn("PatchWarden 1.0.0", text)
        self.assertIn("WEB-PRD-01", text)
        self.assertIn("ACTIONS (P0 and P1 hosts)", text)
        self.assertIn("contacts no host", text)

    def test_console_lists_warnings(self):
        text = render_console(self.report)
        self.assertIn("WEB-DMZ-04", text)

    def test_sarif_structure(self):
        sarif = json.loads(render_sarif(self.report))
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "PatchWarden")
        self.assertTrue(run["tool"]["driver"]["rules"])
        self.assertTrue(run["results"])

    def test_sarif_has_patch_results(self):
        sarif = json.loads(render_sarif(self.report))
        rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        self.assertIn("PW-PATCH-VULNERABLE", rule_ids)
        self.assertIn("PW-PATCH-UNKNOWN", rule_ids)

    def test_sarif_rule_metadata(self):
        sarif = json.loads(render_sarif(self.report))
        rules = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
        self.assertEqual(rules["PW-HOST-001"]["properties"]["severity"], "critical")
        self.assertIn("CVE-2026-142748", rules["PW-HOST-001"]["properties"]["tags"])

    def test_html_renders(self):
        html = render_html(self.report)
        self.assertTrue(html.startswith("<!doctype html>"))
        self.assertIn("WEB-PRD-01", html)
        self.assertIn("badge p0", html)
        self.assertIn("</html>", html)

    def test_html_escapes_hostnames(self):
        report = json.loads(json.dumps(self.report))
        report["hosts"][0]["hostname"] = "<script>alert(1)</script>"
        html = render_html(report)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)


if __name__ == "__main__":
    unittest.main()
