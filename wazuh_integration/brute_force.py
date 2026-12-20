
from collections import defaultdict
from datetime import datetime, timedelta, timezone


# Detection configuration
WINDOW_SECONDS = 60
FAILURE_THRESHOLD_MEDIUM = 2
FAILURE_THRESHOLD_HIGH = 5


def _parse_timestamp(value):
    """Parse ISO timestamps and normalize them to UTC."""

    if isinstance(value, datetime):
        timestamp = value
    elif isinstance(value, str) and value.strip():
        timestamp = datetime.fromisoformat(
            value.strip().replace("Z", "+00:00")
        )
    else:
        raise ValueError("Invalid or missing event timestamp.")

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return timestamp.astimezone(timezone.utc)


def detect_brute_force(events):
    """
    Detect repeated authentication failures using a sliding window.

    Grouping:
        - With source IP: agent + source IP.
        - Without source IP: agent + username.

    Duplicate event IDs are counted once.
    """

    if not isinstance(events, (list, tuple)):
        raise ValueError("Events must be a list or tuple.")

    groups = defaultdict(list)
    seen_event_ids = set()

    for event in events:

        if not isinstance(event, dict):
            raise ValueError("Each event must be a dictionary.")

        # Ignore successful and unrelated events.
        if (
            event.get("event_action") != "authentication-failure"
            or event.get("event_outcome") != "failure"
        ):
            continue

        event_id = event.get("source_event_id")

        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("Missing or invalid event ID.")

        if event_id in seen_event_ids:
            continue

        timestamp = _parse_timestamp(event.get("event_time"))

        agent = event.get("agent")

        if not isinstance(agent, str) or not agent.strip():
            raise ValueError("Missing agent name.")

        source_ip = event.get("source_ip")
        username = event.get("username")

        if source_ip:
            group_key = (agent, "ip", source_ip)
        else:
            if not isinstance(username, str) or not username.strip():
                raise ValueError(
                    "Username required when source IP is unavailable."
                )

            group_key = (agent, "user", username)

        seen_event_ids.add(event_id)

        groups[group_key].append({
            "timestamp": timestamp,
            "event_id": event_id,
            "username": username,
        })

    alerts = []

    for group_key, records in groups.items():

        agent, group_type, group_value = group_key

        records.sort(key=lambda record: record["timestamp"])

        left = 0
        max_attempts = 0
        best_window_start = None
        best_window_end = None

        times = [record["timestamp"] for record in records]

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

        usernames = sorted({
            record["username"]
            for record in records
            if record["username"]
        })

        alerts.append({
            "agent": agent,
            "source_ip": (
                group_value if group_type == "ip" else None
            ),
            "username": (
                group_value if group_type == "user"
                else usernames[0] if len(usernames) == 1
                else None
            ),
            "usernames": usernames,
            "total_failures": len(records),
            "max_attempts": max_attempts,
            "severity": severity,
            "window_start": best_window_start.isoformat(),
            "window_end": best_window_end.isoformat(),
        })

    return alerts
