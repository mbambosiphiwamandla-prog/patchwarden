import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from patchwarden.cli import main

from .helpers import CATALOG, FIXTURES

INVENTORY = str(FIXTURES / "inventory" / "fleet.json")
LOGS = str(FIXTURES / "logs")


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_catalog(self):
        code, out, _ = run("catalog", "--catalog", str(CATALOG))
        self.assertEqual(code, 0)
        self.assertIn("CVE-2026-142748", out)
        self.assertIn("2 baselines validated", out)

    def test_catalog_json(self):
        code, out, _ = run("catalog", "--catalog", str(CATALOG), "--json")
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)), 2)

    def test_triage_console(self):
        code, out, _ = run("triage", "--inventory", INVENTORY, "--logs", LOGS, "--catalog", str(CATALOG))
        self.assertEqual(code, 0)
        self.assertIn("SUMMARY", out)

    def test_triage_json(self):
        code, out, _ = run(
            "triage", "--inventory", INVENTORY, "--logs", LOGS,
            "--catalog", str(CATALOG), "--format", "json",
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["summary"]["hosts"], 12)

    def test_triage_sarif(self):
        code, out, _ = run(
            "triage", "--inventory", INVENTORY, "--logs", LOGS,
            "--catalog", str(CATALOG), "--format", "sarif",
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["version"], "2.1.0")

    def test_triage_html_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = pathlib.Path(tmp) / "report.html"
            code, out, _ = run(
                "triage", "--inventory", INVENTORY, "--logs", LOGS,
                "--catalog", str(CATALOG), "--format", "html", "--out", str(out_path),
            )
            self.assertEqual(code, 0)
            self.assertIn("wrote", out)
            self.assertIn("PatchWarden", out_path.read_text())

    def test_fail_on_p0(self):
        code, _, _ = run(
            "triage", "--inventory", INVENTORY, "--logs", LOGS,
            "--catalog", str(CATALOG), "--fail-on", "P0",
        )
        self.assertEqual(code, 1)

    def test_fail_on_p0_when_none_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv = pathlib.Path(tmp) / "calm.json"
            inv.write_text(json.dumps({"hosts": [{
                "hostname": "QUIET", "os_family": "windows-server", "os_version": "2019",
                "roles": ["iis"], "aspnet": {"present": True}, "internet_facing": False,
                "criticality": "tier3", "managed": True,
                "last_reboot": "2026-12-13T00:00:00Z",
                "updates": [
                    {"component": "dotnet-framework", "release": "2026-12", "installed_at": "2026-12-09T00:00:00Z"},
                    {"component": "windows", "release": "2026-12", "installed_at": "2026-12-10T00:00:00Z"},
                ],
            }]}))
            code, _, _ = run(
                "triage", "--inventory", str(inv), "--catalog", str(CATALOG), "--fail-on", "P0",
            )
            self.assertEqual(code, 0)

    def test_verify(self):
        code, out, _ = run("verify", "--inventory", INVENTORY, "--catalog", str(CATALOG))
        self.assertEqual(code, 0)
        self.assertIn("CVE-2026-142748", out)
        self.assertIn("WEB-PRD-01", out)

    def test_verify_single_cve(self):
        code, out, _ = run(
            "verify", "--inventory", INVENTORY, "--catalog", str(CATALOG), "--cve", "CVE-2026-105519",
        )
        self.assertEqual(code, 0)
        self.assertNotIn("CVE-2026-142748", out)

    def test_detect(self):
        code, out, _ = run("detect", "--logs", LOGS)
        self.assertEqual(code, 0)
        self.assertIn("PW-HOST-001", out)
        self.assertIn("WEB-PRD-05", out)

    def test_detect_with_no_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "quiet.log"
            path.write_text(
                "#Fields: date time s-computername cs-method cs-uri-stem cs-uri-query "
                "sc-status c-ip cs(User-Agent)\n"
                "2026-12-13 20:00:00 QUIET GET /a.aspx - 200 1.1.1.1 UA\n"
            )
            code, out, _ = run("detect", "--logs", str(path))
            self.assertEqual(code, 0)
            self.assertIn("no detections", out)

    def test_harness(self):
        code, out, _ = run("harness", "--fixtures", str(FIXTURES), "--catalog", str(CATALOG))
        self.assertEqual(code, 0)
        self.assertIn("12/12 hosts matched", out)

    def test_bad_inventory_path_exits_2(self):
        code, _, err = run("triage", "--inventory", "/nonexistent.json", "--catalog", str(CATALOG))
        self.assertEqual(code, 2)
        self.assertIn("error:", err)

    def test_bad_now_exits_2(self):
        code, _, err = run(
            "triage", "--inventory", INVENTORY, "--catalog", str(CATALOG), "--now", "not-a-date",
        )
        self.assertEqual(code, 2)
        self.assertIn("--now", err)

    def test_unknown_cve_exits_2(self):
        code, _, err = run(
            "verify", "--inventory", INVENTORY, "--catalog", str(CATALOG), "--cve", "CVE-1999-0001",
        )
        self.assertEqual(code, 2)
        self.assertIn("no baseline matches", err)


if __name__ == "__main__":
    unittest.main()
