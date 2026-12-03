"""Tests for loghound. Standard library only: python3 -m unittest -v"""

import contextlib
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta

import loghound


SAMPLE = """\
Dec  3 10:00:01 host sshd[1]: Failed password for invalid user admin from 203.0.113.45 port 4000 ssh2
Dec  3 10:00:02 host sshd[2]: Failed password for root from 203.0.113.45 port 4001 ssh2
Dec  3 10:00:03 host sshd[3]: Failed password for root from 203.0.113.45 port 4002 ssh2
Dec  3 10:00:04 host sshd[4]: Failed password for root from 203.0.113.45 port 4003 ssh2
Dec  3 10:00:05 host sshd[5]: Failed password for root from 203.0.113.45 port 4004 ssh2
Dec  3 10:00:06 host sshd[6]: Accepted password for root from 203.0.113.45 port 4005 ssh2
Dec  3 10:30:00 host sshd[7]: Accepted publickey for mahmoud from 192.168.1.20 port 5000 ssh2
Dec  3 10:30:01 host sshd[8]: pam_unix(sshd:session): session opened for user mahmoud
Dec  3 10:31:00 host sshd[9]: something unrelated we do not parse
"""


def parse(text, year=2026):
    return loghound.parse_lines(io.StringIO(text), year)


class TimestampTests(unittest.TestCase):
    def test_syslog_timestamp_uses_given_year(self):
        stamp = loghound.parse_timestamp("Dec  3 10:02:55 host sshd[1]: hi", 2026)
        self.assertEqual(stamp, datetime(2026, 12, 3, 10, 2, 55))

    def test_iso_timestamp_is_used_as_written(self):
        stamp = loghound.parse_timestamp("2024-01-09T23:59:58 host sshd[1]: hi", 2026)
        self.assertEqual(stamp, datetime(2024, 1, 9, 23, 59, 58))

    def test_line_without_timestamp_is_rejected(self):
        self.assertIsNone(loghound.parse_timestamp("garbage line", 2026))


class ParserTests(unittest.TestCase):
    def test_counts_each_kind(self):
        events, ignored = parse(SAMPLE)
        kinds = [event.kind for event in events]
        self.assertEqual(kinds.count("failed"), 5)
        self.assertEqual(kinds.count("accepted"), 2)
        self.assertEqual(ignored, 2)

    def test_invalid_user_is_recognised(self):
        event = parse(SAMPLE)[0][0]
        self.assertEqual(event.user, "admin")
        self.assertEqual(event.ip, "203.0.113.45")
        self.assertEqual(event.kind, "failed")

    def test_events_come_back_in_time_order(self):
        events, _ = parse(SAMPLE)
        self.assertEqual(events, sorted(events, key=lambda event: event.timestamp))

    def test_unparsed_lines_are_ignored_not_fatal(self):
        events, ignored = loghound.parse_lines(["", "random", "Dec  3 10:00:00 x"], 2026)
        self.assertEqual(events, [])
        self.assertEqual(ignored, 3)


class DetectionTests(unittest.TestCase):
    def test_brute_force_fires_at_threshold(self):
        events, _ = parse(SAMPLE)
        findings = loghound.find_brute_force(events, threshold=5, window=timedelta(minutes=10))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].ip, "203.0.113.45")
        self.assertEqual(findings[0].count, 5)

    def test_brute_force_respects_the_window(self):
        events, _ = parse(SAMPLE)
        findings = loghound.find_brute_force(events, threshold=5, window=timedelta(seconds=2))
        self.assertEqual(findings, [])

    def test_success_after_failure_is_high_severity(self):
        events, _ = parse(SAMPLE)
        findings = loghound.find_success_after_failure(events, timedelta(minutes=10))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("root", findings[0].detail)

    def test_quiet_log_has_no_findings(self):
        quiet = (
            "Dec  3 09:00:00 host sshd[1]: Failed password for root from 192.0.2.99 port 4000 ssh2\n"
            "Dec  3 09:30:00 host sshd[2]: Accepted publickey for mahmoud from 192.168.1.20 port 5000 ssh2\n"
        )
        events, _ = parse(quiet)
        self.assertEqual(loghound.analyse(events), [])

    def test_spray_needs_many_usernames(self):
        log = "\n".join(
            f"Dec  3 11:15:0{i} host sshd[{i}]: Failed password for invalid user u{i} "
            f"from 198.51.100.7 port 33{i}00 ssh2"
            for i in range(6)
        )
        events, _ = parse(log)
        findings = loghound.find_password_spray(events, min_users=5, window=timedelta(minutes=10))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].count, 5)
        self.assertEqual(len(findings[0].users), 5)

    def test_findings_are_sorted_worst_first(self):
        events, _ = parse(SAMPLE)
        findings = loghound.analyse(events, threshold=3)
        self.assertEqual(findings[0].severity, "high")


class CommandLineTests(unittest.TestCase):
    def _write(self, folder):
        path = os.path.join(folder, "auth.log")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(SAMPLE)
        return path

    def test_json_output_shape(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self._write(folder)
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = loghound.main(["report", path, "--json", "--year", "2026"])

        payload = json.loads(buffer.getvalue())
        self.assertEqual(code, 1)  # findings mean a non-zero exit code
        self.assertEqual(payload["summary"]["failed"], 5)
        self.assertEqual(payload["settings"]["threshold"], 5)
        self.assertTrue(payload["findings"])
        self.assertIn("rule", payload["findings"][0])

    def test_clean_log_exits_zero(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "auth.log")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(
                    "Dec  3 09:00:00 host sshd[1]: Accepted password for a from 10.0.0.1 port 1 ssh2\n"
                )
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = loghound.main(["report", path, "--no-color"])
        self.assertEqual(code, 0)

    def test_missing_file_exits_two(self):
        buffer = io.StringIO()
        with contextlib.redirect_stderr(buffer):
            code = loghound.main(["report", "/nope/does-not-exist.log"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
