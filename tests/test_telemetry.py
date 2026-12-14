import pathlib
import tempfile
import unittest

from patchwarden.telemetry import load_telemetry, parse_host_events, parse_iis_log

from .helpers import FIXTURES

HEADER = (
    "#Software: Microsoft Internet Information Services 10.0\n"
    "#Version: 1.0\n"
    "#Fields: date time s-computername cs-method cs-uri-stem cs-uri-query "
    "sc-status c-ip cs(User-Agent)\n"
)


class IisParsingTests(unittest.TestCase):
    def test_basic_line(self):
        text = HEADER + "2026-12-13 20:58:11 WEB-PRD-01 GET /default.aspx - 200 198.51.100.24 Mozilla/5.0\n"
        records, errors = parse_iis_log(text, "t")
        self.assertEqual(errors, [])
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record.host, "WEB-PRD-01")
        self.assertEqual(record.method, "GET")
        self.assertEqual(record.uri_stem, "/default.aspx")
        self.assertEqual(record.status, 200)
        self.assertEqual(record.ts.hour, 20)

    def test_query_string_kept_separate(self):
        text = HEADER + "2026-12-13 20:00:00 H GET /a.aspx x=1 200 1.1.1.1 UA\n"
        records, _ = parse_iis_log(text)
        self.assertEqual(records[0].uri, "/a.aspx?x=1")

    def test_no_query(self):
        text = HEADER + "2026-12-13 20:00:00 H GET /a.aspx - 200 1.1.1.1 UA\n"
        records, _ = parse_iis_log(text)
        self.assertEqual(records[0].uri, "/a.aspx")

    def test_comment_lines_skipped(self):
        text = HEADER + "# note\n\n2026-12-13 20:00:00 H GET /a.aspx - 200 1.1.1.1 UA\n"
        records, errors = parse_iis_log(text)
        self.assertEqual(len(records), 1)
        self.assertEqual(errors, [])

    def test_data_before_header_is_an_error(self):
        text = "2026-12-13 20:00:00 H GET /a.aspx - 200 1.1.1.1 UA\n"
        records, errors = parse_iis_log(text)
        self.assertEqual(records, [])
        self.assertEqual(len(errors), 1)
        self.assertIn("before #Fields", errors[0])

    def test_wrong_field_count_is_an_error(self):
        text = HEADER + "2026-12-13 20:00:00 H GET\n"
        records, errors = parse_iis_log(text)
        self.assertEqual(records, [])
        self.assertIn("expected 9 fields", errors[0])

    def test_unreadable_date_is_an_error(self):
        text = HEADER + "yesterday 20:00:00 H GET /a.aspx - 200 1.1.1.1 UA\n"
        records, errors = parse_iis_log(text)
        self.assertEqual(records, [])
        self.assertIn("date/time", errors[0])

    def test_bad_status_becomes_zero(self):
        text = HEADER + "2026-12-13 20:00:00 H GET /a.aspx - abc 1.1.1.1 UA\n"
        records, _ = parse_iis_log(text)
        self.assertEqual(records[0].status, 0)

    def test_dash_hostname_becomes_empty(self):
        text = HEADER + "2026-12-13 20:00:00 - GET /a.aspx - 200 1.1.1.1 UA\n"
        records, _ = parse_iis_log(text)
        self.assertEqual(records[0].host, "")


class HostEventParsingTests(unittest.TestCase):
    def test_valid_line(self):
        text = '{"ts":"2026-12-13T20:00:00Z","host":"H","event":"process_start","parent":"w3wp.exe","image":"cmd.exe"}'
        events, errors = parse_host_events(text)
        self.assertEqual(errors, [])
        self.assertEqual(events[0].image, "cmd.exe")

    def test_bad_json(self):
        events, errors = parse_host_events("{nope}")
        self.assertEqual(events, [])
        self.assertIn("not valid JSON", errors[0])

    def test_missing_ts(self):
        events, errors = parse_host_events('{"host":"H","event":"x"}')
        self.assertEqual(events, [])
        self.assertIn("ts", errors[0])

    def test_missing_host(self):
        events, errors = parse_host_events('{"ts":"2026-12-13T20:00:00Z","event":"x"}')
        self.assertEqual(events, [])
        self.assertIn("host", errors[0])

    def test_non_object_line(self):
        events, errors = parse_host_events('["a"]')
        self.assertEqual(events, [])
        self.assertIn("JSON object", errors[0])

    def test_comment_lines_skipped(self):
        events, errors = parse_host_events('# note\n{"ts":"2026-12-13T20:00:00Z","host":"H","event":"x"}')
        self.assertEqual(len(events), 1)
        self.assertEqual(errors, [])


class LoaderTests(unittest.TestCase):
    def test_fixture_tree_split_by_extension(self):
        requests, events, errors = load_telemetry([FIXTURES / "logs"])
        self.assertEqual(errors, [])
        self.assertEqual(len(events), 5)
        self.assertGreater(len(requests), 10)
        self.assertTrue(all(r.host for r in requests))

    def test_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            load_telemetry(["/nonexistent/logs"])

    def test_single_file_path(self):
        requests, events, _ = load_telemetry([FIXTURES / "logs" / "iis" / "web-prd-02.log"])
        self.assertEqual(events, [])
        self.assertEqual(len(requests), 6)

    def test_tmp_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "a.log"
            path.write_text(HEADER + "2026-12-13 20:00:00 H GET /a.aspx - 200 1.1.1.1 UA\n")
            requests, events, _ = load_telemetry([tmp])
            self.assertEqual(len(requests), 1)
            self.assertEqual(events, [])


if __name__ == "__main__":
    unittest.main()
