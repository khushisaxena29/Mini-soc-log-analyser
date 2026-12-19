
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
import argparse


# Detection thresholds
WINDOW_SECONDS = 60
FAILURE_THRESHOLD_MEDIUM = 2
FAILURE_THRESHOLD_HIGH = 5
SUCCESS_ALERT_THRESHOLD = 3
SUCCESS_ALERT_WINDOW_MINUTES = 5


def parse_logs(file_path):
    """Read and validate login events from a log file."""

    events = []
    errors = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                parts = line.split()

                if len(parts) < 5:
                    raise ValueError("Missing log fields")

                timestamp = datetime.strptime(
                    parts[0] + " " + parts[1],
                    "%Y-%m-%d %H:%M:%S"
                )

                fields = {}

                for part in parts[2:]:
                    if "=" not in part:
                        raise ValueError("Invalid field format")

                    key, value = part.split("=", 1)
                    fields[key] = value

                user = fields.get("USER")
                ip = fields.get("IP")
                status = fields.get("STATUS")

                if not user or not ip:
                    raise ValueError("Missing username or IP")

                if status not in ("SUCCESS", "FAILED"):
                    raise ValueError("Invalid login status")

                events.append({
                    "timestamp": timestamp,
                    "user": user,
                    "ip": ip,
                    "status": status
                })

            except (ValueError, IndexError) as error:
                errors.append(
                    f"Line {line_number}: {error}"
                )

    return events, errors


def detect_brute_force(events):
    """Detect repeated failed logins within a 60-second window."""

    ip_failures = defaultdict(list)

    for event in events:
        if event["status"] == "FAILED":
            ip_failures[event["ip"]].append(event["timestamp"])

    alerts = []

    for ip, times in ip_failures.items():

        times.sort()
        max_attempts = 0

        for i in range(len(times)):
            window_end = times[i] + timedelta(
                seconds=WINDOW_SECONDS
            )

            attempts = sum(
                1 for timestamp in times
                if times[i] <= timestamp <= window_end
            )

            max_attempts = max(max_attempts, attempts)

        if max_attempts >= FAILURE_THRESHOLD_HIGH:
            severity = "HIGH"

        elif max_attempts >= FAILURE_THRESHOLD_MEDIUM:
            severity = "MEDIUM"

        else:
            severity = "LOW"

        alerts.append({
            "ip": ip,
            "total_failures": len(times),
            "max_attempts": max_attempts,
            "severity": severity
        })

    return alerts


def detect_success_after_failures(events):
    """Detect successful login after repeated failures."""

    user_events = defaultdict(list)

    for event in events:
        key = (event["ip"], event["user"])
        user_events[key].append(event)

    alerts = []

    for (ip, user), records in user_events.items():

        records.sort(key=lambda event: event["timestamp"])
        failed_times = []

        for event in records:

            timestamp = event["timestamp"]

            if event["status"] == "FAILED":
                failed_times.append(timestamp)

            elif event["status"] == "SUCCESS":

                recent_failures = [
                    t for t in failed_times
                    if timestamp - timedelta(
                        minutes=SUCCESS_ALERT_WINDOW_MINUTES
                    ) <= t < timestamp
                ]

                if len(recent_failures) >= SUCCESS_ALERT_THRESHOLD:

                    alerts.append({
                        "ip": ip,
                        "user": user,
                        "failed_attempts": len(recent_failures),
                        "successful_login": timestamp
                    })

                # Clear previous failures after a successful login.
                failed_times = []

    return alerts


def generate_report(events, brute_force_alerts,
                    login_alerts, errors):

    report = []

    report.append("=" * 55)
    report.append("             MINI SOC SECURITY REPORT")
    report.append("=" * 55)

    report.append(f"\nTotal valid login events: {len(events)}")

    report.append("\n--- REPEATED FAILED LOGIN ANALYSIS ---")

    for alert in brute_force_alerts:

        report.append(f"\nIP Address: {alert['ip']}")
        report.append(
            f"Total failed attempts: {alert['total_failures']}"
        )
        report.append(
            f"Maximum attempts in 60 seconds: {alert['max_attempts']}"
        )
        report.append(f"Severity: {alert['severity']}")

    report.append("\n--- SUCCESS AFTER FAILED LOGIN ANALYSIS ---")

    if login_alerts:

        for alert in login_alerts:

            report.append("\nALERT: Suspicious successful login detected!")
            report.append(f"IP Address: {alert['ip']}")
            report.append(f"Targeted User: {alert['user']}")
            report.append(
                f"Previous failed attempts: {alert['failed_attempts']}"
            )
            report.append(
                f"Successful login: {alert['successful_login']}"
            )

    else:
        report.append("No suspicious successful logins detected.")

    report.append("\n--- LOG VALIDATION ---")

    if errors:
        for error in errors:
            report.append(error)
    else:
        report.append("No malformed log records found.")

    report.append("\n" + "=" * 55)
    report.append("Investigation completed.")
    report.append("=" * 55)

    return "\n".join(report)


def main():

    parser = argparse.ArgumentParser(
        description="Mini SOC Login Log Analyser"
    )

    parser.add_argument(
        "logfile",
        nargs="?",
        default="sample_logs.txt",
        help="Path to the login log file"
    )

    parser.add_argument(
        "--output",
        default="reports/security_report.txt",
        help="Path to save the security report"
    )

    args = parser.parse_args()

    file_path = Path(args.logfile)

    if not file_path.is_file():
        print(f"Error: Log file not found: {file_path}")
        return

    events, errors = parse_logs(file_path)

    brute_force_alerts = detect_brute_force(events)

    login_alerts = detect_success_after_failures(events)

    report = generate_report(
        events,
        brute_force_alerts,
        login_alerts,
        errors
    )

    print(report)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    output_path.write_text(report, encoding="utf-8")

    print(f"\nReport saved to: {output_path}")


if __name__ == "__main__":
    main()
