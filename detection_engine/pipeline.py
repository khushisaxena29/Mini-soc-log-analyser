import json

from detection_engine.log_parser import parse_logs
from detection_engine.detection_rules import (
    detect_brute_force,
    detect_success_after_failures
)
from storage.database import initialize_database, save_alert


def run_analysis(log_file, db_path="data/soc_alerts.db"):
    """Parse logs, detect threats, and store alerts in SQLite."""

    initialize_database(db_path)

    events, errors = parse_logs(log_file)

    brute_force_alerts = detect_brute_force(events)
    suspicious_login_alerts = detect_success_after_failures(events)

    saved_alerts = 0

    # Save brute-force alerts
    for alert in brute_force_alerts:

        ip = alert["ip"]

        event_time = alert["window_end"]

        alert_id = save_alert(
            alert_type="BRUTE_FORCE",
            severity=alert["severity"],
            source_ip=ip,
            event_time=event_time,
            description=(
                f"{alert['max_attempts']} failed attempts "
                f"within 60 seconds"
            ),
            details_json=json.dumps(alert),
            db_path=db_path
        )

        if alert_id is not None:
            saved_alerts += 1

    # Save suspicious successful logins
    for alert in suspicious_login_alerts:

        alert_id = save_alert(
            alert_type="SUSPICIOUS_SUCCESS_AFTER_FAILURES",
            severity="HIGH",
            source_ip=alert["ip"],
            username=alert["user"],
            event_time=alert["successful_login"].isoformat(sep=" "),
            description=(
                f"Successful login after "
                f"{alert['failed_attempts']} failed attempts"
            ),
            details_json=json.dumps(alert, default=str),
            db_path=db_path
        )

        if alert_id is not None:
            saved_alerts += 1

    return {
        "total_events": len(events),
        "malformed_lines": len(errors),
        "brute_force_alerts": len(brute_force_alerts),
        "suspicious_login_alerts": len(suspicious_login_alerts),
        "saved_alerts": saved_alerts,
        "errors": errors
    }
