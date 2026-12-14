import json
import pathlib
import tempfile
import unittest

from patchwarden.catalog import CatalogError, load_baseline, load_catalog, parse_baseline

from .helpers import CATALOG

VALID = {
    "cve": "CVE-2026-999999",
    "name": "Test",
    "title": "Test baseline",
    "component": "iis",
    "severity": "high",
    "impact": "Something bad",
    "reboot_required": True,
    "applicability": {"os_families": ["windows-server"], "os_versions": ["2019"]},
    "requirements": [
        {"id": "r1", "component": "windows", "min_release": "2026-12", "label": "December update"}
    ],
    "references": ["https://example.invalid/advisory"],
}


def clone(**overrides):
    data = json.loads(json.dumps(VALID))
    data.update(overrides)
    return data


class CatalogTests(unittest.TestCase):
    def test_shipped_catalog_loads_two_baselines(self):
        loaded = load_catalog(CATALOG)
        self.assertEqual([b.cve for b in loaded], ["CVE-2026-105519", "CVE-2026-142748"])

    def test_shipped_baselines_require_a_reboot(self):
        for baseline in load_catalog(CATALOG):
            self.assertTrue(baseline.reboot_required)
            self.assertEqual(baseline.severity, "critical")
            self.assertTrue(baseline.references)

    def test_parse_minimal_baseline(self):
        baseline = parse_baseline(VALID)
        self.assertEqual(baseline.cve, "CVE-2026-999999")
        self.assertEqual(len(baseline.requirements), 1)
        self.assertEqual(baseline.requirements[0].min_release, "2026-12")

    def test_missing_required_key(self):
        data = clone()
        del data["impact"]
        with self.assertRaises(CatalogError):
            parse_baseline(data)

    def test_bad_cve_id(self):
        with self.assertRaises(CatalogError):
            parse_baseline(clone(cve="2026-1234"))

    def test_empty_os_families(self):
        with self.assertRaises(CatalogError):
            parse_baseline(clone(applicability={"os_families": [], "os_versions": ["2019"]}))

    def test_empty_requirements(self):
        with self.assertRaises(CatalogError):
            parse_baseline(clone(requirements=[]))

    def test_requirement_without_label(self):
        bad = [{"component": "windows", "min_release": "2026-12"}]
        with self.assertRaises(CatalogError):
            parse_baseline(clone(requirements=bad))

    def test_requirement_bad_release_format(self):
        bad = [{"component": "windows", "min_release": "2026-12-01", "label": "x"}]
        with self.assertRaises(CatalogError):
            parse_baseline(clone(requirements=bad))

    def test_alternative_bad_release_format(self):
        bad = [
            {
                "component": "windows",
                "min_release": "2026-12",
                "label": "x",
                "alternatives": [{"component": "iis", "min_release": "December"}],
            }
        ]
        with self.assertRaises(CatalogError):
            parse_baseline(clone(requirements=bad))

    def test_no_references(self):
        with self.assertRaises(CatalogError):
            parse_baseline(clone(references=[]))

    def test_duplicate_cve_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp)
            (path / "a.json").write_text(json.dumps(VALID))
            (path / "b.json").write_text(json.dumps(VALID))
            with self.assertRaises(CatalogError):
                load_catalog(path)

    def test_empty_directory_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(CatalogError):
                load_catalog(tmp)

    def test_missing_directory_rejected(self):
        with self.assertRaises(CatalogError):
            load_catalog("/nonexistent/catalog")

    def test_invalid_json_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "bad.json"
            path.write_text("{not json")
            with self.assertRaises(CatalogError):
                load_baseline(path)

    def test_alternatives_are_kept(self):
        data = clone(
            requirements=[
                {
                    "component": "windows",
                    "min_release": "2026-12",
                    "label": "x",
                    "alternatives": [{"component": "iis", "min_release": "2026-12"}],
                }
            ]
        )
        baseline = parse_baseline(data)
        self.assertEqual(baseline.requirements[0].alternatives[0]["component"], "iis")


if __name__ == "__main__":
    unittest.main()
