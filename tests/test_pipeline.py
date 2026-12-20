from detection_engine.pipeline import run_analysis
from storage.database import get_alerts


def test_pipeline_processes_sample_logs(tmp_path):
    db_path = tmp_path / "pipeline_test.db"

    result = run_analysis(
        "sample_logs.txt",
        db_path
    )

    assert result["total_events"] == 18
    assert result["malformed_lines"] == 0
    assert result["brute_force_alerts"] == 4
    assert result["suspicious_login_alerts"] == 1
    assert result["saved_alerts"] == 5


def test_pipeline_saves_alerts_to_database(tmp_path):
    db_path = tmp_path / "pipeline_test.db"

    run_analysis("sample_logs.txt", db_path)

    alerts = get_alerts(db_path=db_path)

    assert len(alerts) == 5


def test_pipeline_stores_suspicious_login(tmp_path):
    db_path = tmp_path / "pipeline_test.db"

    run_analysis("sample_logs.txt", db_path)

    alerts = get_alerts(db_path=db_path)

    suspicious_alerts = [
        alert for alert in alerts
        if alert["alert_type"] == "SUSPICIOUS_SUCCESS_AFTER_FAILURES"
    ]

    assert len(suspicious_alerts) == 1
    assert suspicious_alerts[0]["severity"] == "HIGH"
    assert suspicious_alerts[0]["username"] == "admin"
def test_pipeline_does_not_save_duplicate_alerts(tmp_path):
    db_path = tmp_path / "dedup_test.db"

    first_run = run_analysis("sample_logs.txt", db_path)
    second_run = run_analysis("sample_logs.txt", db_path)

    assert first_run["saved_alerts"] == 5
    assert second_run["saved_alerts"] == 0

    alerts = get_alerts(db_path=db_path)

    assert len(alerts) == 5
def test_pipeline_stores_brute_force_detection_window_timestamps(tmp_path):
    import json

    db_path = tmp_path / "timestamp_test.db"

    result = run_analysis("sample_logs.txt", db_path)

    assert result["saved_alerts"] == 5

    alerts = get_alerts(db_path=db_path)

    brute_force_alerts = [
        alert for alert in alerts
        if alert["alert_type"] == "BRUTE_FORCE"
    ]

    assert len(brute_force_alerts) == 4

    for alert in brute_force_alerts:
        details = json.loads(alert["details_json"])

        assert alert["event_time"] == details["window_end"]
        assert "window_start" in details
        assert "window_end" in details
