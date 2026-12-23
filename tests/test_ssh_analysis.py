from pathlib import Path
import unittest

from ssh_analysis import ssh_local_analysis


FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "ssh-demo.log"


class SSHAnalysisTests(unittest.TestCase):
    def test_fixture_exposes_counts_rules_timestamps_and_line_numbers(self):
        report, severity, summary = ssh_local_analysis(FIXTURE.read_text())
        self.assertEqual(severity, "MEDIUM")
        self.assertEqual(summary["total_lines"], 9)
        self.assertEqual(
            summary["event_counts"],
            {"failed_auth": 5, "invalid_user": 1, "pam_auth_failure": 1, "accepted": 2},
        )
        self.assertEqual(summary["alert_count"], 2)
        self.assertEqual([alert["severity"] for alert in summary["alerts"]], ["MEDIUM", "LOW"])
        self.assertEqual(summary["alerts"][0]["lines"], [1, 7])
        self.assertEqual(summary["alerts"][1]["lines"], [1, 3, 4, 5, 6])
        self.assertIn("09:00:25+00:00", report)
        self.assertIn("L7: 2026", report)

    def test_ipv6_sources_use_canonical_address(self):
        raw = ("Nov 28 09:00:00 demo sshd-session[1]: Failed password for analyst from 2001:0db8::1 port 52001\n"
               "Nov 28 09:00:02 demo sshd-session[2]: Accepted publickey for analyst from 2001:db8::1 port 52002")
        _, severity, summary = ssh_local_analysis(raw)
        self.assertEqual(severity, "MEDIUM")
        self.assertEqual(summary["alerts"][0]["source"], "2001:db8::1")

    def test_unrelated_service_messages_and_clean_logins_do_not_raise_alerts(self):
        raw = ("Nov 28 09:00:00 demo sudo: Failed password for analyst from 192.0.2.14 port 52001\n"
               "Nov 28 09:00:01 demo sshd[1]: Accepted password for analyst from 192.0.2.14 port 52001")
        _, severity, summary = ssh_local_analysis(raw)
        self.assertEqual(severity, "INFO")
        self.assertEqual(summary["event_counts"]["accepted"], 1)
        self.assertEqual(summary["event_counts"]["failed_auth"], 0)
        self.assertEqual(summary["alerts"], [])

    def test_failure_threshold_counts_explicit_failures_without_double_counting_pam(self):
        line = "Failed password for analyst from 192.0.2.14 port 52001"
        pam = "pam_unix(sshd:auth): authentication failure; rhost=192.0.2.14 user=analyst"
        _, severity, summary = ssh_local_analysis("\n".join([line] * 4 + [pam]))
        self.assertEqual(severity, "INFO")
        self.assertEqual(summary["event_counts"]["pam_auth_failure"], 1)
        _, severity, summary = ssh_local_analysis("\n".join([line] * 5 + [pam]))
        self.assertEqual(severity, "LOW")
        self.assertEqual(summary["alerts"][0]["lines"], [1, 2, 3, 4, 5])

    def test_correlation_requires_comparable_times_and_failure_before_login(self):
        failure = "demo sshd[1]: Failed password for analyst from 192.0.2.14 port 52001"
        accepted = "demo sshd[1]: Accepted publickey for analyst from 192.0.2.14 port 52002"
        for fail_time, login_time, expected in [
            ("09:00:00", "09:10:00", "MEDIUM"),
            ("09:00:00", "09:10:01", "INFO"),
            ("09:01:00", "09:00:00", "INFO"),
        ]:
            with self.subTest(fail_time=fail_time, login_time=login_time):
                raw = f"Nov 28 {fail_time} {failure}\nNov 28 {login_time} {accepted}"
                self.assertEqual(ssh_local_analysis(raw)[1], expected)

        for raw in [
            f"{failure}\nNov 28 09:00:05 {accepted}",
            f"Nov 28 09:00:00 {failure}\n2026-11-28T09:00:05Z {accepted}",
            f"2026-99-28T09:00:00Z {failure}\n2026-11-28T09:00:05Z {accepted}",
        ]:
            with self.subTest(raw=raw):
                self.assertEqual(ssh_local_analysis(raw)[1], "INFO")

    def test_correlation_uses_timestamps_even_when_file_order_is_inverted(self):
        raw = (
            "2026-11-28T08:05:00-01:00 demo sshd[1]: Accepted password for analyst from 192.0.2.14 port 52002\n"
            "2026-11-28T08:10:00Z demo sshd[1]: Failed password for analyst from 192.0.2.14 port 52001\n"
            "2026-11-28T09:00:00Z demo sshd[1]: Failed password for analyst from 192.0.2.14 port 52001"
        )
        report, severity, summary = ssh_local_analysis(raw)
        self.assertEqual(severity, "MEDIUM")
        self.assertEqual(summary["alerts"][0]["lines"], [1, 3])
        self.assertIn("2026-11-28T09:00:00Z a 2026-11-28T08:05:00-01:00", report)

    def test_shared_address_with_distinct_accounts_is_not_a_login_chain(self):
        failure = "2026-01-01T00:00:00Z demo sshd: Failed password for alice from 192.0.2.1 port 222"
        success = "2026-01-01T00:00:01Z demo sshd: Accepted publickey for bob from 192.0.2.1 port 223"
        self.assertEqual(ssh_local_analysis(failure + "\n" + success)[1], "INFO")
        prefix = "a" * 80
        raw = failure.replace("alice", prefix+"alice") + "\n" + success.replace("bob", prefix+"bob")
        self.assertEqual(ssh_local_analysis(raw)[1], "INFO")

    def test_temporal_threshold_is_inclusive_and_uses_comparable_timestamps(self):
        for last, expected in [("00:10:00", "LOW"), ("00:10:01", "INFO")]:
            times = [last, "00:04:00", "00:03:00", "00:02:00", "00:00:00"]
            raw = "\n".join(f"2026-01-01T{t}Z demo sshd: Failed password for alice from 192.0.2.1 port 22"
                            for t in times)
            report, severity, summary = ssh_local_analysis(raw)
            self.assertEqual(severity, expected)
            self.assertEqual(summary["event_counts"]["failed_auth"], 5)
            if expected == "LOW":
                self.assertIn("00:00:00Z a 2026-01-01T00:10:00Z", report)

    def test_timezone_rollover_outside_datetime_range_is_unusable(self):
        raw = "0001-01-01T00:00:00+01:00 demo sshd: Failed password for alice from 192.0.2.1 port 222"
        self.assertEqual(ssh_local_analysis(raw)[1], "INFO")
