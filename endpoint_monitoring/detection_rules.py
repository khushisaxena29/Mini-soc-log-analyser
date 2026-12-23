from collections import defaultdict
from datetime import datetime, timedelta


AUTH_FAILURE_WINDOW_SECONDS = 60
AUTH_FAILURE_THRESHOLD_MEDIUM = 3
AUTH_FAILURE_THRESHOLD_HIGH = 5


def detect_repeated_sudo_auth_failures(events):
    """Detect repeated PAM sudo authentication failures within a time window."""

    grouped_events = defaultdict(list)
    seen_cursors = set()

    for event in events:
        if not isinstance(event, dict):
            continue

        if event.get("event_type") != "auth_failure":
            continue

        description = event.get("description", "")

        if not isinstance(description, str):
            continue

        if "pam_unix(sudo:auth): authentication failure" not in description.lower():
            continue

        username = event.get("username")
        hostname = event.get("hostname")
        event_time = event.get("event_time")
        cursor = event.get("journal_cursor")

        if (
            not isinstance(username, str) or not username.strip()
            or not isinstance(hostname, str) or not hostname.strip()
            or not isinstance(event_time, str)
        ):
            continue

        if cursor is not None:
            if not isinstance(cursor, str) or not cursor.strip():
                continue
            if cursor in seen_cursors:
                continue

        try:
            timestamp = datetime.fromisoformat(event_time)
        except (TypeError, ValueError):
            continue

        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            continue

        if cursor is not None:
            seen_cursors.add(cursor)

        grouped_events[(hostname, username)].append(timestamp)

    alerts = []

    for (hostname, username), timestamps in grouped_events.items():
        timestamps.sort()

        left = 0
        max_attempts = 0
        best_start = None
        best_end = None

        for right in range(len(timestamps)):
            while (
                timestamps[right] - timestamps[left]
                > timedelta(seconds=AUTH_FAILURE_WINDOW_SECONDS)
            ):
                left += 1

            current_attempts = right - left + 1

            if current_attempts > max_attempts:
                max_attempts = current_attempts
                best_start = timestamps[left]
                best_end = timestamps[right]

        if max_attempts >= AUTH_FAILURE_THRESHOLD_HIGH:
            severity = "HIGH"
        elif max_attempts >= AUTH_FAILURE_THRESHOLD_MEDIUM:
            severity = "MEDIUM"
        else:
            continue

        alerts.append({
            "hostname": hostname,
            "username": username,
            "failed_attempts": max_attempts,
            "severity": severity,
            "window_start": best_start.isoformat(),
            "window_end": best_end.isoformat(),
        })

    return alerts
