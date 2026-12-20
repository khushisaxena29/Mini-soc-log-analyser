import json
from datetime import datetime
from collections.abc import Mapping


def get_field(data, path, default=None):
    """Read both flat dotted fields and nested JSON fields."""

    if not isinstance(data, Mapping):
        return default

    if path in data:
        return data[path]

    current = data

    for part in path.split("."):
        if not isinstance(current, Mapping):
            return default

        if part not in current:
            return default

        current = current[part]

    return current


def normalize_wazuh_finding(finding):
    """
    Normalize a Wazuh failed-authentication finding.

    Supports:
    - Flat dotted Wazuh fields.
    - Nested JSON fields.
    - Events with or without source IP addresses.
    """

    if not isinstance(finding, Mapping):
        raise ValueError("Finding must be a dictionary.")

    # Extract timestamp.
    timestamp = get_field(finding, "@timestamp")

    if not timestamp:
        raise ValueError("Missing timestamp.")

    try:
        if isinstance(timestamp, datetime):
            event_time = timestamp.isoformat()
        else:
            event_time = str(timestamp)
            datetime.fromisoformat(
                event_time.replace("Z", "+00:00")
            )
    except (TypeError, ValueError):
        raise ValueError("Invalid timestamp format.") from None

    # Extract a stable event identifier.
    source_event_id = (
        get_field(finding, "event.doc_id")
        or get_field(finding, "wazuh.event.id")
    )

    if not source_event_id:
        raise ValueError("Missing event identifier.")

    source_event_id = str(source_event_id).strip()

    if not source_event_id:
        raise ValueError("Missing event identifier.")

    # Validate event classification.
    action = get_field(finding, "event.action")
    outcome = get_field(finding, "event.outcome")

    categories = get_field(
        finding, "event.category", []
    )

    if isinstance(categories, str):
        categories = [categories]

    if (
        action != "authentication-failure"
        or outcome != "failure"
        or "authentication" not in categories
    ):
        raise ValueError(
            "Unsupported event: expected failed authentication."
        )

    # Extract severity.
    raw_severity = get_field(finding, "wazuh.rule.level")

    severity_mapping = {
        "low": "LOW",
        "medium": "MEDIUM",
        "high": "HIGH"
    }

    severity = severity_mapping.get(
        str(raw_severity).strip().lower()
    )

    if severity is None:
        raise ValueError("Missing or unsupported severity.")

    # Extract event information.
    username = get_field(finding, "user.name")

    source_ip = (
        get_field(finding, "source.ip")
        or get_field(finding, "source_ip")
    )

    process = get_field(finding, "process.name")
    process_pid = get_field(finding, "process.pid")
    agent = get_field(finding, "wazuh.agent.name")

    message = (
        get_field(finding, "message")
        or get_field(finding, "event.original")
        or "Failed authentication event"
    )

    # Preserve the original Wazuh finding.
    details_json = json.dumps(
        finding,
        sort_keys=True,
        default=str
    )

    return {
        "source_event_id": source_event_id,
        "alert_type": "WAZUH_AUTH_FAILURE",
        "severity": severity,
        "source_ip": source_ip,
        "username": username,
        "event_time": event_time,
        "description": str(message),
        "process": process,
        "process_pid": process_pid,
        "agent": agent,
        "event_action": action,
        "event_outcome": outcome,
        "details_json": details_json
    }
