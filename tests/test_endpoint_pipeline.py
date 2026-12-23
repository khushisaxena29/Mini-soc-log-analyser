from storage.database import get_alerts
from storage.database import save_endpoint_event
from endpoint_monitoring.pipeline import collect_and_store_recent_events
from storage.database import initialize_database, get_endpoint_events


def test_collect_and_store_events(monkeypatch, tmp_path):
    events = [
        {
            "hostname": "test-host",
            "event_type": "sudo_command",
            "username": "testuser",
            "process": "sudo",
            "process_pid": 1234,
            "event_time": "2026-12-22T10:00:00+00:00",
            "event_epoch": 1797933600.0,
            "description": "test sudo command",
            "details": {}
        }
    ]

    monkeypatch.setattr(
        "endpoint_monitoring.pipeline.read_recent_journal_events",
        lambda limit: events
    )

    db_path = tmp_path / "test_soc.db"
    initialize_database(db_path)

    result = collect_and_store_recent_events(
        limit=10,
        db_path=db_path
    )

    records = get_endpoint_events(db_path=db_path)

    assert result == {
        "read": 1,
        "stored": 1,
        "duplicates": 0,
        "alerts_created": 0
    }
    assert len(records) == 1
    assert records[0]["event_type"] == "sudo_command"


def test_pipeline_skips_duplicate_events(monkeypatch, tmp_path):
    events = [
        {
            "hostname": "test-host",
            "event_type": "sudo_command",
            "username": "testuser",
            "process": "sudo",
            "process_pid": 1234,
            "event_time": "2026-12-22T10:00:00+00:00",
            "event_epoch": 1797933600.0,
            "description": "test sudo command",
            "details": {}
        }
    ]

    monkeypatch.setattr(
        "endpoint_monitoring.pipeline.read_recent_journal_events",
        lambda limit: events
    )

    db_path = tmp_path / "test_soc.db"
    initialize_database(db_path)

    first = collect_and_store_recent_events(db_path=db_path)
    second = collect_and_store_recent_events(db_path=db_path)

    assert first["stored"] == 1
    assert second["stored"] == 0
    assert second["duplicates"] == 1
def test_different_journal_cursors_are_saved(tmp_path):
    db_path = tmp_path / "cursor_test.db"
    initialize_database(db_path)

    event = {
        "hostname": "test-host",
        "event_type": "sudo_command",
        "username": "testuser",
        "process": "sudo",
        "process_pid": 1234,
        "event_time": "2026-12-22T10:00:00+00:00",
        "event_epoch": 1797933600.0,
        "description": "test sudo command",
        "details": {},
        "journal_cursor": "cursor-001"
    }

    first = save_endpoint_event(event, db_path=db_path)

    second_event = event.copy()
    second_event["journal_cursor"] = "cursor-002"

    second = save_endpoint_event(second_event, db_path=db_path)

    records = get_endpoint_events(db_path=db_path)

    assert first is True
    assert second is True
    assert len(records) == 2


def test_same_journal_cursor_is_deduplicated(tmp_path):
    db_path = tmp_path / "cursor_duplicate_test.db"
    initialize_database(db_path)

    event = {
        "hostname": "test-host",
        "event_type": "sudo_command",
        "username": "testuser",
        "process": "sudo",
        "process_pid": 1234,
        "event_time": "2026-12-22T10:00:00+00:00",
        "event_epoch": 1797933600.0,
        "description": "test sudo command",
        "details": {},
        "journal_cursor": "cursor-001"
    }

    first = save_endpoint_event(event, db_path=db_path)
    second = save_endpoint_event(event, db_path=db_path)

    assert first is True
    assert second is False

def test_pipeline_creates_sudo_auth_alert(monkeypatch, tmp_path):
    from datetime import datetime, timedelta, timezone

    base_time = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    events = []

    for i in range(3):
        timestamp = base_time + timedelta(seconds=i * 10)

        events.append({
            "hostname": "test-host",
            "event_type": "auth_failure",
            "username": "testuser",
            "process": "sudo",
            "process_pid": 1000 + i,
            "event_time": timestamp.isoformat(),
            "event_epoch": timestamp.timestamp(),
            "description": (
                "pam_unix(sudo:auth): authentication failure; "
                "logname=testuser uid=1000"
            ),
            "details": {},
            "journal_cursor": f"cursor-{i}"
        })

    monkeypatch.setattr(
        "endpoint_monitoring.pipeline.read_recent_journal_events",
        lambda limit: events
    )

    db_path = tmp_path / "alert_test.db"
    initialize_database(db_path)

    result = collect_and_store_recent_events(db_path=db_path)

    alerts = get_alerts(db_path=db_path)

    assert result["stored"] == 3
    assert result["alerts_created"] == 1
    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "SUDO_AUTH_FAILURE"
    assert alerts[0]["severity"] == "MEDIUM"
    assert alerts[0]["username"] == "testuser"


def test_pipeline_does_not_create_duplicate_sudo_alerts(
    monkeypatch,
    tmp_path
):
    from datetime import datetime, timedelta, timezone

    base_time = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    events = []

    for i in range(3):
        timestamp = base_time + timedelta(seconds=i * 10)

        events.append({
            "hostname": "test-host",
            "event_type": "auth_failure",
            "username": "testuser",
            "process": "sudo",
            "process_pid": 2000 + i,
            "event_time": timestamp.isoformat(),
            "event_epoch": timestamp.timestamp(),
            "description": (
                "pam_unix(sudo:auth): authentication failure; "
                "logname=testuser uid=1000"
            ),
            "details": {},
            "journal_cursor": f"duplicate-test-{i}"
        })

    monkeypatch.setattr(
        "endpoint_monitoring.pipeline.read_recent_journal_events",
        lambda limit: events
    )

    db_path = tmp_path / "duplicate_alert_test.db"
    initialize_database(db_path)

    first = collect_and_store_recent_events(db_path=db_path)
    second = collect_and_store_recent_events(db_path=db_path)

    alerts = get_alerts(db_path=db_path)

    assert first["alerts_created"] == 1
    assert second["alerts_created"] == 0
    assert len(alerts) == 1
