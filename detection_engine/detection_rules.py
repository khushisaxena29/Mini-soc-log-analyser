from collections import defaultdict
from datetime import timedelta


# Detection thresholds
WINDOW_SECONDS = 60
FAILURE_THRESHOLD_MEDIUM = 2
FAILURE_THRESHOLD_HIGH = 5

SUCCESS_ALERT_THRESHOLD = 3
SUCCESS_ALERT_WINDOW_MINUTES = 5


def detect_brute_force(events):
    """Detect repeated failed logins using a sliding window."""

    ip_failures = defaultdict(list)

    for event in events:
        if event["status"] == "FAILED":
            ip_failures[event["ip"]].append(event["timestamp"])

    alerts = []

    for ip, times in ip_failures.items():

        times.sort()

        left = 0
        max_attempts = 0
        best_window_start = None
        best_window_end = None

        for right in range(len(times)):

            while (
                times[right] - times[left]
                > timedelta(seconds=WINDOW_SECONDS)
            ):
                left += 1

            current_attempts = right - left + 1

            if current_attempts > max_attempts:
                max_attempts = current_attempts
                best_window_start = times[left]
                best_window_end = times[right]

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
            "severity": severity,
            "window_start": best_window_start.isoformat(sep=" "),
            "window_end": best_window_end.isoformat(sep=" ")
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

                failed_times = []

    return alerts
