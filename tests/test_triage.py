import unittest

from patchwarden.inventory import parse_ts
from patchwarden.models import (
    STATE_NOT_APPLICABLE,
    STATE_PATCHED,
    STATE_PENDING_REBOOT,
    STATE_UNKNOWN,
    STATE_VULNERABLE,
    Finding,
)
from patchwarden.triage import (
    priority_for,
    score_host,
    summarise,
    triage_fleet,
)

from .helpers import baselines, host


def finding(rule_id, hostname="WEB-TEST-01", kind="request"):
    return Finding(
        rule_id=rule_id,
        title=rule_id,
        severity="critical",
        host=hostname,
        kind=kind,
        cves=["CVE-2026-142748"],
        mitre=["T1190"],
        count=1,
        first_seen="2026-12-13T20:00:00+00:00",
        last_seen="2026-12-13T20:00:00+00:00",
        samples=["sample"],
    )


class PriorityTests(unittest.TestCase):
    def test_compromise_is_always_p0(self):
        self.assertEqual(priority_for(host(), STATE_PATCHED, True, False), "P0")

    def test_vulnerable_with_attempts_is_p0(self):
        self.assertEqual(priority_for(host(), STATE_VULNERABLE, False, True), "P0")

    def test_vulnerable_alone_is_p1(self):
        self.assertEqual(priority_for(host(), STATE_VULNERABLE, False, False), "P1")

    def test_pending_reboot_alone_is_p1(self):
        self.assertEqual(priority_for(host(), STATE_PENDING_REBOOT, False, False), "P1")

    def test_unknown_is_p2(self):
        self.assertEqual(priority_for(host(), STATE_UNKNOWN, False, False), "P2")

    def test_patched_with_attempts_is_p2(self):
        self.assertEqual(priority_for(host(), STATE_PATCHED, False, True), "P2")

    def test_patched_and_quiet_is_p3(self):
        self.assertEqual(priority_for(host(), STATE_PATCHED, False, False), "P3")

    def test_out_of_scope_is_p3(self):
        self.assertEqual(priority_for(host(), STATE_NOT_APPLICABLE, False, False), "P3")


class ScoreTests(unittest.TestCase):
    def test_internet_vulnerable_compromised_caps_at_100(self):
        score, breakdown = score_host(host(), STATE_VULNERABLE, True, True)
        self.assertEqual(score, 100)
        self.assertEqual(breakdown["telemetry"], 40)

    def test_internal_quiet_patched_scores_low(self):
        score, _ = score_host(host(internet_facing=False, criticality="tier3"), STATE_PATCHED, False, False)
        self.assertEqual(score, 15)

    def test_out_of_scope_scores_zero(self):
        score, breakdown = score_host(host(), STATE_NOT_APPLICABLE, False, False)
        self.assertEqual(score, 0)
        self.assertEqual(sum(breakdown.values()), 0)

    def test_attempts_add_fifteen(self):
        base, _ = score_host(host(), STATE_PATCHED, False, False)
        with_attempts, _ = score_host(host(), STATE_PATCHED, False, True)
        self.assertEqual(with_attempts - base, 15)


class FleetTests(unittest.TestCase):
    def setUp(self):
        self.baselines = list(baselines().values())

    def test_vulnerable_host_gets_install_action(self):
        triages = triage_fleet([host(updates=[])], self.baselines, [])
        actions = " ".join(triages[0].actions)
        self.assertIn("Install", actions)
        self.assertIn("December 2026", actions)

    def test_pending_reboot_gets_reboot_action(self):
        triages = triage_fleet([host(last_reboot=parse_ts("2026-12-01T00:00:00Z"))], self.baselines, [])
        actions = " ".join(triages[0].actions)
        self.assertIn("Reboot", actions)

    def test_unknown_gets_collect_evidence_action(self):
        triages = triage_fleet([host(updates=None)], self.baselines, [])
        actions = " ".join(triages[0].actions)
        self.assertIn("Collect the missing evidence", actions)

    def test_compromise_gets_isolation_and_key_rotation(self):
        triages = triage_fleet([host()], self.baselines, [finding("PW-HOST-001", kind="host")])
        actions = " ".join(triages[0].actions)
        self.assertIn("isolate", actions)
        self.assertIn("machine keys", actions)

    def test_end_of_life_host_is_flagged(self):
        triages = triage_fleet([host(os_version="2012 R2", updates=[])], self.baselines, [])
        actions = " ".join(triages[0].actions)
        self.assertIn("end of support", actions)

    def test_stale_agent_warns(self):
        triages = triage_fleet(
            [host(agent_last_seen=parse_ts("2026-12-01T00:00:00Z"))],
            self.baselines,
            [],
            now=parse_ts("2026-12-14T18:00:00Z"),
        )
        self.assertTrue(any("days ago" in w for w in triages[0].warnings))

    def test_unmanaged_host_warns(self):
        triages = triage_fleet([host(managed=False)], self.baselines, [])
        self.assertTrue(any("not managed" in w for w in triages[0].warnings))

    def test_findings_match_case_insensitively(self):
        triages = triage_fleet([host(hostname="WEB-TEST-01")], self.baselines, [finding("PW-REQ-002", "web-test-01")])
        self.assertEqual(len(triages[0].findings), 1)

    def test_sorting_puts_p0_first(self):
        hosts = [host(hostname="QUIET"), host(hostname="BAD", updates=[])]
        triages = triage_fleet(hosts, self.baselines, [])
        self.assertEqual(triages[0].host.hostname, "BAD")
        self.assertEqual(triages[0].priority, "P1")
        self.assertEqual(triages[1].priority, "P3")

    def test_worst_state_across_baselines(self):
        # No updates: vulnerable on both baselines.
        triages = triage_fleet([host(updates=[])], self.baselines, [])
        self.assertEqual(triages[0].state, STATE_VULNERABLE)
        self.assertEqual(len(triages[0].verdicts), 2)

    def test_summary_counts_and_coverage(self):
        hosts = [host(hostname="A"), host(hostname="B", updates=None), host(hostname="C", os_family="linux")]
        triages = triage_fleet(hosts, self.baselines, [])
        summary = summarise(triages, [])
        self.assertEqual(summary["hosts"], 3)
        self.assertEqual(summary["in_scope"], 2)
        self.assertEqual(summary["verifiable_share_pct"], 50)
        self.assertEqual(summary["by_priority"]["P2"], 1)

    def test_summary_counts_findings(self):
        triages = triage_fleet([host()], self.baselines, [finding("PW-REQ-001")])
        summary = summarise(triages, [finding("PW-REQ-001")])
        self.assertEqual(summary["findings"], 1)
        self.assertEqual(summary["hosts_with_attempts"], 1)


if __name__ == "__main__":
    unittest.main()


class UninventoriedHostTests(unittest.TestCase):
    def test_findings_on_unknown_hosts_are_counted(self):
        triages = triage_fleet([host(hostname="KNOWN")], list(baselines().values()), [])
        summary = summarise(triages, [finding("PW-REQ-002", "GHOST-SRV-9")])
        self.assertEqual(summary["findings_on_uninventoried_hosts"], 1)
        self.assertEqual(summary["uninventoried_hosts"], ["GHOST-SRV-9"])

    def test_no_uninventoried_hosts_when_all_match(self):
        triages = triage_fleet([host(hostname="KNOWN")], list(baselines().values()), [])
        summary = summarise(triages, [finding("PW-REQ-002", "known")])
        self.assertEqual(summary["findings_on_uninventoried_hosts"], 0)
        self.assertEqual(summary["uninventoried_hosts"], [])
