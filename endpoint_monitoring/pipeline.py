
import hashlib
import json

from endpoint_monitoring.journal_collector import read_recent_journal_events
from endpoint_monitoring.detection_rules import detect_repeated_sudo_auth_failures

from storage.database import (
    save_endpoint_event,
    get_endpoint_events,
    save_alert
)


def collect_and_store_recent_events(limit=100, db_path=None):
    """Collect, store, detect, and persist endpoint security alerts."""

    events = read_recent_journal_events(limit=limit)

    stored = 0
    duplicates = 0

    # Step 1: Persist collected endpoint events.
    for event in events:
        if db_path is None:
            is_saved = save_endpoint_event(event)
        else:
            is_saved = save_endpoint_event(event, db_path=db_path)

        if is_saved:
            stored += 1
        else:
            duplicates += 1

    # Step 2: Identify valid authentication-failure timestamps.
    auth_events = [
        event
        for event in events
        if (
            isinstance(event, dict)
            and event.get("event_type") == "auth_failure"
            and isinstance(event.get("event_epoch"), (int, float))
            and not isinstance(event.get("event_epoch"), bool)
        )
    ]

    alerts_created = 0

    if auth_events:
        latest_epoch = max(
            event["event_epoch"] for event in auth_events
        )

        # Step 3: Retrieve persisted authentication failures.
        query_args = {
            "limit": 10000,
            "event_type": "auth_failure",
            "since_epoch": latest_epoch - 60
        }

        if db_path is not None:
            query_args["db_path"] = db_path

        stored_events = get_endpoint_events(**query_args)

        # Step 4: Run sudo authentication detection.
        detected_alerts = detect_repeated_sudo_auth_failures(
            stored_events
        )

        # Step 5: Persist detected alerts.
        for alert in detected_alerts:
            details = {
                "hostname": alert["hostname"],
                "failed_attempts": alert["failed_attempts"],
                "window_start": alert["window_start"],
                "window_end": alert["window_end"]
            }

            details_json = json.dumps(
                details,
                sort_keys=True
            )

            identity = (
                f'{alert["hostname"]}:'
                f'{alert["username"]}:'
                f'{alert["window_start"]}'
            )

            source_event_id = (
                "endpoint:sudo-auth:"
                + hashlib.sha256(
                    identity.encode("utf-8")
                ).hexdigest()
            )

            alert_args = {
                "alert_type": "SUDO_AUTH_FAILURE",
                "severity": alert["severity"],
                "source_ip": None,
                "username": alert["username"],
                "event_time": alert["window_end"],
                "description": (
                    f'{alert["failed_attempts"]} sudo authentication '
                    f'failures for user {alert["username"]} '
                    f'on host {alert["hostname"]} within 60 seconds.'
                ),
                "details_json": details_json,
                "source_event_id": source_event_id
            }

            if db_path is not None:
                alert_args["db_path"] = db_path

            alert_id = save_alert(**alert_args)

            if alert_id is not None:
                alerts_created += 1

    return {
        "read": len(events),
        "stored": stored,
        "duplicates": duplicates,
        "alerts_created": alerts_created
    }
