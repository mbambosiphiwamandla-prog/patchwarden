import json
import pathlib
import tempfile
import unittest

from patchwarden.inventory import InventoryError, load_inventory, parse_host, parse_ts

from .helpers import FIXTURES


class TimestampTests(unittest.TestCase):
    def test_z_suffix(self):
        self.assertEqual(parse_ts("2026-12-14T18:00:00Z").hour, 18)

    def test_offset(self):
        parsed = parse_ts("2026-12-14T20:00:00+02:00")
        self.assertEqual(parsed.utcoffset().total_seconds(), 7200)

    def test_naive_gets_utc(self):
        self.assertIsNotNone(parse_ts("2026-12-14T18:00:00").tzinfo)

    def test_none_and_empty(self):
        self.assertIsNone(parse_ts(None))
        self.assertIsNone(parse_ts(""))

    def test_garbage(self):
        self.assertIsNone(parse_ts("yesterday"))


class InventoryTests(unittest.TestCase):
    def test_fixture_fleet_loads(self):
        meta, hosts = load_inventory(FIXTURES / "inventory" / "fleet.json")
        self.assertEqual(len(hosts), 12)
        self.assertIn("synthetic", meta["source"])
        self.assertEqual(meta["generated_at"], "2026-12-14T18:15:00Z")

    def test_updates_parsed(self):
        _, hosts = load_inventory(FIXTURES / "inventory" / "fleet.json")
        first = hosts[0]
        self.assertEqual(first.hostname, "WEB-PRD-01")
        self.assertEqual(len(first.updates), 3)
        self.assertEqual(first.updates[0]["component"], "dotnet-framework")
        self.assertIsNotNone(first.updates[0]["installed_at"])

    def test_missing_updates_is_none_with_warning(self):
        host = parse_host({"hostname": "A", "os_family": "windows-server", "os_version": "2019"}, 1)
        self.assertIsNone(host.updates)
        self.assertTrue(any("update inventory" in w for w in host.warnings))

    def test_null_updates_is_none(self):
        host = parse_host({"hostname": "A", "updates": None}, 1)
        self.assertIsNone(host.updates)

    def test_updates_not_a_list(self):
        host = parse_host({"hostname": "A", "updates": "none"}, 1)
        self.assertIsNone(host.updates)

    def test_update_without_component_dropped(self):
        host = parse_host({"hostname": "A", "updates": [{"release": "2026-12"}]}, 1)
        self.assertEqual(host.updates, [])
        self.assertTrue(any("component or release" in w for w in host.warnings))

    def test_update_not_object_dropped(self):
        host = parse_host({"hostname": "A", "updates": ["KB123"]}, 1)
        self.assertEqual(host.updates, [])

    def test_missing_hostname_placeholder(self):
        host = parse_host({}, 3)
        self.assertEqual(host.hostname, "<unnamed-host-3>")

    def test_os_defaults_unknown(self):
        host = parse_host({"hostname": "A"}, 1)
        self.assertEqual(host.os_family, "unknown")
        self.assertEqual(host.os_version, "unknown")

    def test_internet_facing_must_be_bool(self):
        host = parse_host({"hostname": "A", "internet_facing": "yes"}, 1)
        self.assertFalse(host.internet_facing)
        self.assertTrue(any("internet_facing" in w for w in host.warnings))

    def test_unknown_criticality_falls_back(self):
        host = parse_host({"hostname": "A", "criticality": "platinum"}, 1)
        self.assertEqual(host.criticality, "tier3")

    def test_bad_timestamp_warns(self):
        host = parse_host({"hostname": "A", "last_reboot": "last tuesday"}, 1)
        self.assertIsNone(host.last_reboot)
        self.assertTrue(any("last_reboot" in w for w in host.warnings))

    def test_aspnet_versions_collected(self):
        host = parse_host({"hostname": "A", "aspnet": {"present": True, "versions": ["4.8"]}}, 1)
        self.assertTrue(host.aspnet_present)
        self.assertEqual(host.aspnet_versions, ["4.8"])

    def test_aspnet_present_missing_is_none(self):
        host = parse_host({"hostname": "A", "aspnet": {"versions": ["4.8"]}}, 1)
        self.assertIsNone(host.aspnet_present)

    def test_roles_lowercased(self):
        host = parse_host({"hostname": "A", "roles": ["IIS", "Proxy"]}, 1)
        self.assertEqual(host.roles, ["iis", "proxy"])

    def test_list_form_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "list.json"
            path.write_text(json.dumps([{"hostname": "A"}]))
            meta, hosts = load_inventory(path)
            self.assertEqual(meta, {})
            self.assertEqual(len(hosts), 1)

    def test_missing_file(self):
        with self.assertRaises(InventoryError):
            load_inventory("/nonexistent/fleet.json")

    def test_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "bad.json"
            path.write_text("{oops")
            with self.assertRaises(InventoryError):
                load_inventory(path)

    def test_no_hosts_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "x.json"
            path.write_text(json.dumps({"source": "cmdb"}))
            with self.assertRaises(InventoryError):
                load_inventory(path)

    def test_empty_hosts(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "x.json"
            path.write_text(json.dumps({"hosts": []}))
            with self.assertRaises(InventoryError):
                load_inventory(path)

    def test_non_dict_hosts_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "x.json"
            path.write_text(json.dumps({"hosts": ["nope", {"hostname": "A"}]}))
            _, hosts = load_inventory(path)
            self.assertEqual(len(hosts), 1)


if __name__ == "__main__":
    unittest.main()
