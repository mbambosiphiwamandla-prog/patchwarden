import unittest

from patchwarden.detections import (
    RULE_INDEX,
    detect_all,
    detect_error_burst,
    detect_host_events,
    detect_requests,
)

from .helpers import event, request


def rule_ids(findings):
    return sorted(f.rule_id for f in findings)


class RequestRuleTests(unittest.TestCase):
    def test_cookieless_marker(self):
        findings = detect_requests([request(uri_stem="/app/(X(1)S(abc))/default.aspx")])
        self.assertIn("PW-REQ-001", rule_ids(findings))

    def test_traversal_encoded(self):
        findings = detect_requests([request(uri_stem="/%2e%2e/%2e%2e/web.config")])
        self.assertIn("PW-REQ-002", rule_ids(findings))

    def test_traversal_dot_dot_slash(self):
        findings = detect_requests([request(uri_stem="/..%2f..%2fweb.config")])
        self.assertIn("PW-REQ-002", rule_ids(findings))

    def test_traversal_query_form(self):
        findings = detect_requests([request(uri_stem="/a.aspx", uri_query="p=/..?/x")])
        self.assertIn("PW-REQ-002", rule_ids(findings))

    def test_clean_request_fires_nothing(self):
        findings = detect_requests([request(uri_stem="/default.aspx", uri_query="id=4")])
        self.assertEqual(findings, [])

    def test_webresource_error(self):
        findings = detect_requests([request(uri_stem="/WebResource.axd", uri_query="d=abc", status=500)])
        self.assertIn("PW-REQ-003", rule_ids(findings))

    def test_webresource_success_does_not_fire(self):
        findings = detect_requests([request(uri_stem="/WebResource.axd", uri_query="d=abc", status=200)])
        self.assertNotIn("PW-REQ-003", rule_ids(findings))

    def test_code_fragment(self):
        findings = detect_requests([request(uri_stem="/default.aspx", uri_query="v=Microsoft.VisualBasic")])
        self.assertIn("PW-REQ-004", rule_ids(findings))

    def test_aggregation_counts_and_times(self):
        records = [
            request(uri_stem="/..%2fa", ts=request().ts),
            request(uri_stem="/..%2fb", ts=request().ts.replace(hour=21)),
        ]
        findings = [f for f in detect_requests(records) if f.rule_id == "PW-REQ-002"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].count, 2)
        self.assertLess(findings[0].first_seen, findings[0].last_seen)

    def test_samples_redact_query(self):
        findings = detect_requests([request(uri_stem="/default.aspx", uri_query="v=Microsoft.VisualBasic")])
        finding = [f for f in findings if f.rule_id == "PW-REQ-004"][0]
        self.assertNotIn("Microsoft.VisualBasic", finding.samples[0])
        self.assertIn("[query redacted]", finding.samples[0])

    def test_records_without_host_are_ignored(self):
        findings = detect_requests([request(host="", uri_stem="/..%2fa")])
        self.assertEqual(findings, [])


class HostRuleTests(unittest.TestCase):
    def test_compiler_child_of_web_worker(self):
        findings = detect_host_events(
            [event(image=r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe")]
        )
        self.assertIn("PW-HOST-001", rule_ids(findings))

    def test_csc_also_counts(self):
        findings = detect_host_events([event(image=r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")])
        self.assertIn("PW-HOST-001", rule_ids(findings))

    def test_compiler_from_another_parent_does_not_fire(self):
        findings = detect_host_events([event(parent=r"C:\Windows\explorer.exe", image="vbc.exe")])
        self.assertEqual(findings, [])

    def test_app_web_image_load(self):
        findings = detect_host_events(
            [event(event="image_load", image=r"C:\Temp\App_Web_default.aspx.cdcab7d2.dll")]
        )
        self.assertIn("PW-HOST-002", rule_ids(findings))

    def test_shell_child_of_web_worker(self):
        for binary in ("cmd.exe", "powershell.exe", "certutil.exe"):
            findings = detect_host_events([event(image=rf"C:\Windows\System32\{binary}")])
            self.assertIn("PW-HOST-003", rule_ids(findings), binary)

    def test_web_root_file_creation(self):
        findings = detect_host_events([event(event="file_create", path=r"C:\inetpub\wwwroot\x\shell.aspx")])
        self.assertIn("PW-HOST-004", rule_ids(findings))

    def test_file_outside_web_root_does_not_fire(self):
        findings = detect_host_events([event(event="file_create", path=r"C:\Temp\shell.aspx")])
        self.assertEqual(findings, [])

    def test_non_web_extension_does_not_fire(self):
        findings = detect_host_events([event(event="file_create", path=r"C:\inetpub\wwwroot\logo.png")])
        self.assertEqual(findings, [])

    def test_sample_masks_full_path(self):
        findings = detect_host_events(
            [event(event="file_create", path=r"C:\inetpub\wwwroot\uploads\profile.aspx")]
        )
        self.assertEqual(findings[0].samples[0], "file created: profile.aspx")


class ErrorBurstTests(unittest.TestCase):
    def test_burst_above_threshold(self):
        records = [request(status=500, ts=request().ts.replace(second=i)) for i in range(6)]
        findings = detect_error_burst(records, window_minutes=5, threshold=5)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].count, 6)

    def test_below_threshold(self):
        records = [request(status=500, ts=request().ts.replace(second=i)) for i in range(3)]
        self.assertEqual(detect_error_burst(records), [])

    def test_spread_out_errors_do_not_burst(self):
        records = [
            request(status=500, ts=request().ts.replace(hour=h)) for h in range(6)
        ]
        self.assertEqual(detect_error_burst(records, window_minutes=5, threshold=5), [])

    def test_non_5xx_ignored(self):
        records = [request(status=404) for _ in range(10)]
        self.assertEqual(detect_error_burst(records), [])


class ErrorBurstLargeInputTests(unittest.TestCase):
    def test_many_errors_still_finds_the_window(self):
        records = [
            request(status=500, ts=request().ts.replace(minute=0, second=0).replace(hour=h))
            for h in range(0, 3)
        ]
        records += [request(status=500, ts=request().ts.replace(minute=30, second=i)) for i in range(6)]
        findings = detect_error_burst(records, window_minutes=5, threshold=5)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].count, 6)


class DetectAllTests(unittest.TestCase):
    def test_combines_and_sorts(self):
        findings = detect_all(
            [request(uri_stem="/..%2fa"), request(status=500)],
            [event(image="cmd.exe")],
        )
        self.assertEqual(rule_ids(findings), ["PW-HOST-003", "PW-REQ-002"])
        self.assertEqual([f.host for f in findings], ["WEB-TEST-01", "WEB-TEST-01"])

    def test_rule_index_has_error_burst(self):
        self.assertIn("PW-REQ-005", RULE_INDEX)

    def test_every_rule_declares_severity_and_mitre(self):
        for rule_id, rule in RULE_INDEX.items():
            self.assertIn(rule["severity"], ("critical", "high", "medium", "low"), rule_id)
            self.assertTrue(rule["mitre"], rule_id)


if __name__ == "__main__":
    unittest.main()
