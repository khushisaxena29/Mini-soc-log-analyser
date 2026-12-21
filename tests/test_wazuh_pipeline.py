
import pytest

from storage.database import initialize_database, get_alerts
from wazuh_integration.pipeline import run_wazuh_pipeline


@pytest.fixture
def test_db(tmp_path):
    db_path = tmp_path / "pipeline_test.db"
    initialize_database(db_path)
    return db_path


def make_finding(event_id, seconds, message=None):
    from datetime import datetime, timedelta

    base = datetime.fromisoformat(
        "2026-12-20T21:58:00+05:30"
    )

    timestamp = (base + timedelta(seconds=seconds)).isoformat()

    return {
        "@timestamp": timestamp,
        "event.action": "authentication-failure",
        "event.category": ["authentication"],
        "event.outcome": "failure",
        "event.doc_id": event_id,
        "message": message or (
            "pam_unix(sudo:auth): authentication failure"
        ),
        "process.name": "sudo",
        "process.pid": 7799,
        "user.name": "khushii_29",
        "wazuh.agent.name": "mini-soc-wsl-01",
        "wazuh.rule.level": "low"
    }


def test_pipeline_detects_brute_force_and_saves_alert(test_db):
    findings = [
        make_finding("event-001", 0),
        make_finding("event-002", 30)
    ]

    result = run_wazuh_pipeline(
        findings,
        db_path=test_db
    )

    assert result["total_received"] == 2
    assert result["raw_ingested"] == 2
    assert result["correlated_failures"] == 2
    assert result["brute_force_detections"] == 1
    assert result["brute_force_alerts_saved"] == 1

    alerts = get_alerts(db_path=test_db)

    assert len(alerts) == 3

    derived = [
        alert for alert in alerts
        if alert["alert_type"] == "WAZUH_BRUTE_FORCE"
    ]

    assert len(derived) == 1
    assert derived[0]["severity"] == "MEDIUM"


def test_pipeline_prevents_duplicate_batch_alerts(test_db):
    findings = [
        make_finding("event-101", 0),
        make_finding("event-102", 30)
    ]

    first = run_wazuh_pipeline(findings, db_path=test_db)
    second = run_wazuh_pipeline(findings, db_path=test_db)

    assert first["brute_force_alerts_saved"] == 1
    assert second["raw_ingested"] == 0
    assert second["raw_duplicates"] == 2
    assert second["brute_force_alerts_saved"] == 0

    assert len(get_alerts(db_path=test_db)) == 3


def test_pipeline_ignores_secondary_pam_messages(test_db):
    findings = [
        make_finding(
            "event-201",
            0,
            "pam_unix(sudo:auth): authentication failure"
        ),
        make_finding(
            "event-202",
            5,
            "pam_unix(sudo:auth): conversation failed"
        )
    ]

    result = run_wazuh_pipeline(findings, db_path=test_db)

    assert result["raw_ingested"] == 2
    assert result["correlated_failures"] == 1
    assert result["brute_force_alerts_saved"] == 0


def test_pipeline_continues_after_invalid_finding(test_db):
    invalid = {
        "event.action": "authentication-failure",
        "event.outcome": "failure"
    }

    valid = make_finding("event-301", 0)

    result = run_wazuh_pipeline(
        [invalid, valid],
        db_path=test_db
    )

    assert result["raw_ingested"] == 1
    assert result["raw_rejected"] == 1
    assert len(result["errors"]) == 1
    assert len(get_alerts(db_path=test_db)) == 1
def test_pipeline_detects_brute_force_across_batches(test_db):
    first_batch = [
        make_finding("cross-001", 0),
        make_finding("cross-002", 10)
    ]

    second_batch = [
        make_finding("cross-003", 20),
        make_finding("cross-004", 30),
        make_finding("cross-005", 40)
    ]

    first_result = run_wazuh_pipeline(
        first_batch,
        db_path=test_db
    )

    second_result = run_wazuh_pipeline(
        second_batch,
        db_path=test_db
    )

    assert first_result["brute_force_alerts_saved"] == 1
    assert second_result["correlated_failures"] == 3
    assert second_result["brute_force_detections"] == 1
    assert second_result["brute_force_alerts_saved"] == 1

    alerts = get_alerts(db_path=test_db)

    derived = [
        alert for alert in alerts
        if alert["alert_type"] == "WAZUH_BRUTE_FORCE"
    ]

    assert len(derived) == 2
    assert derived[0]["severity"] == "HIGH"
