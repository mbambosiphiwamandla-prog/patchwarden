import unittest

from patchwarden.inventory import parse_ts
from patchwarden.models import (
    STATE_NOT_APPLICABLE,
    STATE_PATCHED,
    STATE_PENDING_REBOOT,
    STATE_UNKNOWN,
    STATE_VULNERABLE,
)
from patchwarden.verdict import evaluate_fleet, evaluate_host, satisfying_updates

from .helpers import baselines, host, iis_bypass, nemesiis


class ApplicabilityTests(unittest.TestCase):
    def test_linux_host_is_out_of_scope(self):
        verdict = evaluate_host(host(os_family="linux", os_version="debian-12"), nemesiis())
        self.assertEqual(verdict.state, STATE_NOT_APPLICABLE)
        self.assertIn("OS family", verdict.reasons[0])

    def test_windows_version_out_of_scope(self):
        verdict = evaluate_host(host(os_version="2008 R2"), nemesiis())
        self.assertEqual(verdict.state, STATE_NOT_APPLICABLE)
        self.assertIn("2008 R2", verdict.reasons[0])

    def test_no_iis_role_is_out_of_scope(self):
        verdict = evaluate_host(host(roles=["file-server"]), nemesiis())
        self.assertEqual(verdict.state, STATE_NOT_APPLICABLE)

    def test_no_aspnet_is_out_of_scope_for_nemesiis(self):
        verdict = evaluate_host(host(aspnet_present=False), nemesiis())
        self.assertEqual(verdict.state, STATE_NOT_APPLICABLE)

    def test_unknown_aspnet_is_unverified(self):
        verdict = evaluate_host(host(aspnet_present=None), nemesiis())
        self.assertEqual(verdict.state, STATE_UNKNOWN)
        self.assertIn("ASP.NET", verdict.reasons[0])

    def test_iis_bypass_does_not_need_aspnet(self):
        verdict = evaluate_host(host(aspnet_present=False), iis_bypass())
        self.assertEqual(verdict.state, STATE_PATCHED)


class PatchStateTests(unittest.TestCase):
    def test_patched_when_update_and_reboot_are_recorded(self):
        verdict = evaluate_host(host(), nemesiis())
        self.assertEqual(verdict.state, STATE_PATCHED)
        self.assertIn("2026-12-12", verdict.reasons[0])

    def test_vulnerable_when_update_missing(self):
        updates = [{"component": "windows", "release": "2026-12", "installed_at": parse_ts("2026-12-10T00:00:00Z")}]
        verdict = evaluate_host(host(updates=updates), nemesiis())
        self.assertEqual(verdict.state, STATE_VULNERABLE)
        self.assertIn(".NET Framework", verdict.missing[0])

    def test_old_release_does_not_satisfy(self):
        updates = [{"component": "dotnet-framework", "release": "2026-11", "installed_at": parse_ts("2026-11-10T00:00:00Z")}]
        verdict = evaluate_host(host(updates=updates), nemesiis())
        self.assertEqual(verdict.state, STATE_VULNERABLE)

    def test_same_month_satisfies(self):
        updates = [{"component": "dotnet-framework", "release": "2026-12", "installed_at": parse_ts("2026-12-10T00:00:00Z")}]
        verdict = evaluate_host(host(updates=updates), nemesiis())
        self.assertEqual(verdict.state, STATE_PATCHED)

    def test_pending_reboot_when_reboot_predates_install(self):
        verdict = evaluate_host(host(last_reboot=parse_ts("2026-12-01T00:00:00Z")), nemesiis())
        self.assertEqual(verdict.state, STATE_PENDING_REBOOT)
        self.assertIn("not active", verdict.reasons[0])

    def test_unknown_when_no_update_inventory(self):
        verdict = evaluate_host(host(updates=None), nemesiis())
        self.assertEqual(verdict.state, STATE_UNKNOWN)
        self.assertIn("no installed-update inventory", verdict.reasons[0])

    def test_unknown_when_reboot_not_recorded(self):
        verdict = evaluate_host(host(last_reboot=None), nemesiis())
        self.assertEqual(verdict.state, STATE_UNKNOWN)
        self.assertIn("last reboot", verdict.reasons[0])

    def test_unknown_when_install_time_missing(self):
        updates = [{"component": "dotnet-framework", "release": "2026-12", "installed_at": None}]
        verdict = evaluate_host(host(updates=updates), nemesiis())
        self.assertEqual(verdict.state, STATE_UNKNOWN)
        self.assertIn("install time", verdict.reasons[0])

    def test_alternative_component_satisfies_requirement(self):
        updates = [
            {"component": "iis", "release": "2026-12", "installed_at": parse_ts("2026-12-10T00:00:00Z")}
        ]
        verdict = evaluate_host(host(updates=updates), iis_bypass())
        self.assertEqual(verdict.state, STATE_PATCHED)

    def test_evidence_lists_matched_updates(self):
        verdict = evaluate_host(host(), nemesiis())
        self.assertEqual(len(verdict.evidence["matched_updates"]), 1)
        self.assertEqual(verdict.evidence["matched_updates"][0]["release"], "2026-12")

    def test_satisfying_updates_matches_only_requested_component(self):
        requirement = nemesiis().requirements[0]
        updates = [
            {"component": "windows", "release": "2026-12"},
            {"component": "dotnet-framework", "release": "2026-12"},
        ]
        matched = satisfying_updates(requirement, updates)
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["component"], "dotnet-framework")

    def test_fleet_evaluation_covers_every_pair(self):
        hosts = [host(hostname="A"), host(hostname="B")]
        verdicts = evaluate_fleet(hosts, list(baselines().values()))
        self.assertEqual(len(verdicts), 4)


if __name__ == "__main__":
    unittest.main()
