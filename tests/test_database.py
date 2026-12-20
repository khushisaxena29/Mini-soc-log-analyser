import pytest

from storage.database import (
    initialize_database,
    save_alert,
    get_alerts
)


@pytest.fixture
def test_db(tmp_path):
    """Create a temporary database for each test."""
    db_path = tmp_path / "test_soc.db"
    initialize_database(db_path)
    return db_path


def test_initialize_database(test_db):
    alerts = get_alerts(db_path=test_db)
    assert alerts == []


def test_save_alert(test_db):
    alert_id = save_alert(
        alert_type="BRUTE_FORCE",
        severity="HIGH",
        source_ip="192.0.2.10",
        username="admin",
        event_time="2026-12-19 10:30:00",
        description="Multiple failed login attempts",
        db_path=test_db
    )

    assert alert_id == 1


def test_get_saved_alert(test_db):
    save_alert(
        alert_type="BRUTE_FORCE",
        severity="HIGH",
        source_ip="192.0.2.10",
        username="admin",
        event_time="2026-12-19 10:30:00",
        description="Multiple failed login attempts",
        db_path=test_db
    )

    alerts = get_alerts(db_path=test_db)

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["source_ip"] == "192.0.2.10"


def test_filter_by_severity(test_db):
    save_alert(
        "BRUTE_FORCE", "HIGH", "192.0.2.10",
        "2026-12-19 10:30:00", "High severity alert",
        db_path=test_db
    )

    save_alert(
        "SUSPICIOUS_LOGIN", "MEDIUM", "192.0.2.20",
        "2026-12-19 10:35:00", "Medium severity alert",
        db_path=test_db
    )

    alerts = get_alerts(severity="HIGH", db_path=test_db)

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "HIGH"


def test_invalid_severity(test_db):
    with pytest.raises(ValueError):
        get_alerts(severity="CRITICAL", db_path=test_db)


def test_invalid_limit(test_db):
    with pytest.raises(ValueError):
        get_alerts(limit=0, db_path=test_db)
def test_duplicate_alert_is_not_saved(test_db):
    first_id = save_alert(
        alert_type="BRUTE_FORCE",
        severity="HIGH",
        source_ip="192.0.2.10",
        event_time="2026-12-19 10:00:00",
        description="Five failed login attempts",
        db_path=test_db
    )

    second_id = save_alert(
        alert_type="BRUTE_FORCE",
        severity="HIGH",
        source_ip="192.0.2.10",
        event_time="2026-12-19 10:00:00",
        description="Five failed login attempts",
        db_path=test_db
    )

    assert first_id is not None
    assert second_id is None
    assert len(get_alerts(db_path=test_db)) == 1
