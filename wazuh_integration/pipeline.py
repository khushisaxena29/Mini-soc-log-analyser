import hashlib
import json

from storage.database import initialize_database, save_alert

from wazuh_integration.normalizer import normalize_wazuh_finding
from wazuh_integration.correlation import correlate_authentication_failures
from wazuh_integration.brute_force import detect_brute_force


def _generate_detection_id(alert):
    """Generate a stable ID for a derived brute-force finding."""

    identity = {
        "agent": alert["agent"],
        "source_ip": alert["source_ip"],
        "username": alert["username"],
        "usernames": alert["usernames"],
        "window_start": alert["window_start"],
        "window_end": alert["window_end"],
        "max_attempts": alert["max_attempts"]
    }

    serialized = json.dumps(identity, sort_keys=True)

    digest = hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()

    return f"wazuh-bruteforce-{digest}"


def run_wazuh_pipeline(findings, db_path="data/soc_alerts.db"):
    """
    Process Wazuh findings end to end.

    Steps:
        1. Normalize findings.
        2. Save raw authentication findings.
        3. Skip duplicate findings.
        4. Correlate primary authentication failures.
        5. Detect repeated failures.
        6. Save MEDIUM/HIGH brute-force alerts.
    """

    if isinstance(findings, (str, bytes, dict)):
        raise ValueError("Findings must be an iterable of dictionaries.")

    try:
        findings = list(findings)
    except TypeError:
        raise ValueError("Findings must be iterable.") from None

    initialize_database(db_path)

    result = {
        "total_received": len(findings),
        "raw_ingested": 0,
        "raw_duplicates": 0,
        "raw_rejected": 0,
        "correlated_failures": 0,
        "brute_force_detections": 0,
        "brute_force_alerts_saved": 0,
        "errors": []
    }

    fresh_events = []

    # Stage 1: Normalize and persist raw findings.
    for index, finding in enumerate(findings):

        try:
            normalized = normalize_wazuh_finding(finding)

            alert_id = save_alert(
                alert_type=normalized["alert_type"],
                severity=normalized["severity"],
                source_ip=normalized["source_ip"],
                username=normalized["username"],
                event_time=normalized["event_time"],
                description=normalized["description"],
                details_json=normalized["details_json"],
                source_event_id=normalized["source_event_id"],
                db_path=db_path
            )

            if alert_id is None:
                result["raw_duplicates"] += 1
                continue

            result["raw_ingested"] += 1
            fresh_events.append(normalized)

        except ValueError as error:
            result["raw_rejected"] += 1

            result["errors"].append({
                "index": index,
                "error": str(error)
            })

    # Stage 2: Correlate related PAM messages.
    correlated_events = correlate_authentication_failures(
        fresh_events
    )

    result["correlated_failures"] = len(correlated_events)

    if not correlated_events:
        return result

    # Stage 3: Detect repeated authentication failures.
    detections = detect_brute_force(correlated_events)

    significant_detections = [
        detection
        for detection in detections
        if detection["severity"] in ("MEDIUM", "HIGH")
    ]

    result["brute_force_detections"] = len(
        significant_detections
    )

    # Stage 4: Persist derived security alerts.
    for detection in significant_detections:

        derived_id = _generate_detection_id(detection)

        usernames = detection["usernames"]

        description = (
            f"{detection['max_attempts']} failed authentication "
            f"events within 60 seconds on agent "
            f"{detection['agent']}"
        )

        if detection["source_ip"]:
            description += (
                f" from IP {detection['source_ip']}"
            )

        elif detection["username"]:
            description += (
                f" for user {detection['username']}"
            )

        alert_id = save_alert(
            alert_type="WAZUH_BRUTE_FORCE",
            severity=detection["severity"],
            source_ip=detection["source_ip"],
            username=detection["username"],
            event_time=detection["window_end"],
            description=description,
            details_json=json.dumps(
                detection,
                sort_keys=True
            ),
            source_event_id=derived_id,
            db_path=db_path
        )

        if alert_id is not None:
            result["brute_force_alerts_saved"] += 1

    return result
