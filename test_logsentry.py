import unittest
from datetime import datetime
from logsentry import detect_brute_force, count_failures


def make_entry(timestamp, username="alex", ip="192.168.1.10", status="FAILURE"):
    return {
        "timestamp": timestamp,
        "datetime": datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S"),
        "username": username,
        "ip": ip,
        "status": status,
    }


class TestLogSentry(unittest.TestCase):
    def test_flags_five_failures_within_two_minutes(self):
        logs = [
            make_entry(timestamp, ip="192.168.1.99")
            for timestamp in (
                "2026-12-04 09:00:00",
                "2026-12-04 09:00:20",
                "2026-12-04 09:00:40",
                "2026-12-04 09:01:00",
                "2026-12-04 09:01:20",
            )
        ]
        alerts = detect_brute_force(logs)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["ip"], "192.168.1.99")

    def test_does_not_flag_failures_spread_over_an_hour(self):
        logs = [
            make_entry(f"2026-12-04 {hour:02d}:00:00")
            for hour in range(9, 14)
        ]
        self.assertEqual(detect_brute_force(logs), [])

    def test_successful_logins_are_not_counted(self):
        logs = [
            make_entry("2026-12-04 09:00:00", status="SUCCESS")
            for _ in range(6)
        ]
        self.assertEqual(detect_brute_force(logs), [])

    def test_failures_from_different_ips_are_not_combined(self):
        logs = []
        for i in range(3):
            logs.append(make_entry(f"2026-12-04 09:0{i}:00", ip="192.168.1.10"))
            logs.append(make_entry(f"2026-12-04 09:0{i}:10", ip="192.168.1.20"))
        self.assertEqual(detect_brute_force(logs), [])

    def test_counts_failures_by_ip_and_username(self):
        logs = [
            make_entry("2026-12-04 09:00:00", username="alex", ip="192.168.1.10"),
            make_entry("2026-12-04 09:00:10", username="alex", ip="192.168.1.20"),
            make_entry("2026-12-04 09:00:20", username="riya", ip="192.168.1.10"),
        ]
        ip_counts, user_counts = count_failures(logs)
        self.assertEqual(ip_counts["192.168.1.10"], 2)
        self.assertEqual(user_counts["alex"], 2)
        self.assertEqual(user_counts["riya"], 1)


if __name__ == "__main__":
    unittest.main()
