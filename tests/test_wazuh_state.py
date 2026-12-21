
import pytest
from datetime import datetime, timedelta

from storage.database import (
    initialize_database,
    save_authentication_event,
    get_authentication_events_since
)


@pytest.fixture
def test_db(tmp_path):
    db_path = tmp_path / "state_test.db"
    initialize_database(db_path)
    return db_path


def make_event(event_id, seconds):
    base = datetime.fromisoformat(
        "2026-12-20T21:58:00+05:30"
    )

    timestamp = (base + timedelta(seconds=seconds)).isoformat()

    return {
        "source_event_id": event_id,
        "event_time": timestamp,
        "agent": "mini-soc-wsl-01",
        "username": "khushii_29",
        "source_ip": None,
        "process": "sudo",
        "process_pid": 7799,
        "description": "PAM authentication failure",
        "event_action": "authentication-failure",
        "event_outcome": "failure"
    }


def test_save_authentication_event(test_db):
    event = make_event("event-001", 0)

    saved = save_authentication_event(
        event,
        db_path=test_db
    )

    assert saved is True


def test_duplicate_authentication_event_is_ignored(test_db):
    event = make_event("event-002", 0)

    first = save_authentication_event(event, db_path=test_db)
    second = save_authentication_event(event, db_path=test_db)

    assert first is True
    assert second is False


def test_retrieve_persistent_authentication_events(test_db):
    first = make_event("event-003", 0)
    second = make_event("event-004", 30)

    save_authentication_event(first, db_path=test_db)
    save_authentication_event(second, db_path=test_db)

    reference_epoch = datetime.fromisoformat(
        second["event_time"]
    ).timestamp()

    events = get_authentication_events_since(
        reference_epoch - 60,
        db_path=test_db
    )

    assert len(events) == 2
    assert events[0]["source_event_id"] == "event-003"
    assert events[1]["source_event_id"] == "event-004"


def test_old_events_are_excluded(test_db):
    old_event = make_event("event-005", 0)
    new_event = make_event("event-006", 90)

    save_authentication_event(old_event, db_path=test_db)
    save_authentication_event(new_event, db_path=test_db)

    reference_epoch = datetime.fromisoformat(
        new_event["event_time"]
    ).timestamp()

    events = get_authentication_events_since(
        reference_epoch - 60,
        db_path=test_db
    )

    assert len(events) == 1
    assert events[0]["source_event_id"] == "event-006"
