"""LogSentry - Week 2: Detect repeated failed logins."""

import argparse
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# Change these two settings to adjust the detection rule.
FAILURE_THRESHOLD = 5
WINDOW_MINUTES = 2

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[A-Za-z0-9_.-]+) "
    r"ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) "
    r"status=(?P<status>SUCCESS|FAILURE)$"
)

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def parse_log_file(file_path):
    """Read a log file and return (total_lines, parsed_logs, malformed_count)."""
    parsed_logs = []
    malformed_count = 0
    total_lines = 0

    try:
        with open(file_path, "r", encoding="utf-8") as log_file:
            for line_number, line in enumerate(log_file, start=1):
                total_lines += 1
                line = line.strip()

                match = LOG_PATTERN.match(line)
                if not match:
                    malformed_count += 1
                    print(f"Skipping malformed line {line_number}: {line}")
                    continue

                entry = match.groupdict()
                try:
                    entry["datetime"] = datetime.strptime(
                        entry["timestamp"], TIMESTAMP_FORMAT
                    )
                except ValueError:
                    malformed_count += 1
                    print(f"Skipping invalid timestamp on line {line_number}")
                    continue

                parsed_logs.append(entry)

    except FileNotFoundError:
        print(f"Error: File not found: {file_path}")
        return None

    return total_lines, parsed_logs, malformed_count


def count_failures(parsed_logs):
    """Return failed-login counts grouped by IP address and username."""
    ip_counts = Counter()
    user_counts = Counter()

    for entry in parsed_logs:
        if entry["status"] == "FAILURE":
            ip_counts[entry["ip"]] += 1
            user_counts[entry["username"]] += 1

    return ip_counts, user_counts


def detect_brute_force(parsed_logs, threshold=FAILURE_THRESHOLD,
                       window_minutes=WINDOW_MINUTES):
    """Flag an IP with threshold failures inside any sliding time window."""
    if threshold < 1:
        raise ValueError("threshold must be at least 1")
    if window_minutes <= 0:
        raise ValueError("window_minutes must be greater than 0")

    failures_by_ip = defaultdict(list)
    for entry in parsed_logs:
        if entry["status"] == "FAILURE":
            event_time = entry.get("datetime")
            if event_time is None:
                event_time = datetime.strptime(
                    entry["timestamp"], TIMESTAMP_FORMAT
                )
            failures_by_ip[entry["ip"]].append(event_time)

    alerts = []
    window = timedelta(minutes=window_minutes)

    for ip_address, times in failures_by_ip.items():
        times.sort()
        left = 0
        for right, current_time in enumerate(times):
            while current_time - times[left] > window:
                left += 1

            count_in_window = right - left + 1
            if count_in_window >= threshold:
                alerts.append({
                    "ip": ip_address,
                    "count": count_in_window,
                    "window_minutes": window_minutes,
                    "first_failure": times[left].strftime(TIMESTAMP_FORMAT),
                    "last_failure": current_time.strftime(TIMESTAMP_FORMAT),
                })
                # One alert per IP is enough; avoid duplicate alerts.
                break

    return alerts


def main():
    parser = argparse.ArgumentParser(
        description="Parse authentication logs and detect repeated failures."
    )
    parser.add_argument(
        "logfile",
        nargs="?",
        default="sample_auth.log",
        help="Path to the log file (default: sample_auth.log)",
    )
    args = parser.parse_args()

    result = parse_log_file(args.logfile)
    if result is None:
        return

    total_lines, parsed_logs, malformed_count = result
    successful = sum(entry["status"] == "SUCCESS" for entry in parsed_logs)
    failed = sum(entry["status"] == "FAILURE" for entry in parsed_logs)
    ip_counts, user_counts = count_failures(parsed_logs)
    alerts = detect_brute_force(parsed_logs)

    print("\n========== LOGSENTRY SUMMARY ==========")
    print(f"Total lines read : {total_lines}")
    print(f"Valid log entries: {len(parsed_logs)}")
    print(f"Successful logins: {successful}")
    print(f"Failed logins    : {failed}")
    print(f"Malformed lines  : {malformed_count}")

    print("\nTop 5 IP addresses by failed-login count:")
    for ip_address, count in ip_counts.most_common(5):
        print(f"  {ip_address}: {count}")

    print("\nFailed-login counts by username:")
    for username, count in user_counts.most_common():
        print(f"  {username}: {count}")

    print("\nBrute-force alerts:")
    if not alerts:
        print("  No suspicious IP activity detected.")
    else:
        for alert in alerts:
            print(
                f"  ALERT: {alert['ip']} had {alert['count']} or more "
                f"failures within {alert['window_minutes']} minutes "
                f"({alert['first_failure']} to {alert['last_failure']})"
            )
    print("=======================================")


if __name__ == "__main__":
    main()
