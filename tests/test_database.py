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


def test_save_alert_without_source_ip(test_db):
    alert_id = save_alert(
        alert_type="WAZUH_AUTH_FAILURE",
        severity="LOW",
        source_ip=None,
        username="khushii_29",
        event_time="2026-12-20 21:58:15",
        description="Failed sudo authentication",
        source_event_id="wazuh-event-001",
        db_path=test_db
    )

    assert alert_id is not None

    alerts = get_alerts(db_path=test_db)
    assert alerts[0]["source_ip"] is None
    assert alerts[0]["source_event_id"] == "wazuh-event-001"


def test_duplicate_wazuh_event_is_not_saved(test_db):
    first_id = save_alert(
        alert_type="WAZUH_AUTH_FAILURE",
        severity="LOW",
        source_ip=None,
        username="khushii_29",
        event_time="2026-12-20 21:58:15",
        description="Failed sudo authentication",
        source_event_id="wazuh-event-002",
        db_path=test_db
    )

    second_id = save_alert(
        alert_type="WAZUH_AUTH_FAILURE",
        severity="LOW",
        source_ip=None,
        username="khushii_29",
        event_time="2026-12-20 21:58:15",
        description="Repeated fetch of the same event",
        source_event_id="wazuh-event-002",
        db_path=test_db
    )

    assert first_id is not None
    assert second_id is None
    assert len(get_alerts(db_path=test_db)) == 1
def test_migrate_existing_v2_database(tmp_path):
    import sqlite3

    db_path = tmp_path / "existing_v2.db"

    # Create an old V2 database schema.
    connection = sqlite3.connect(db_path)

    connection.execute("""
        CREATE TABLE alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            username TEXT,
            event_time TEXT NOT NULL,
            description TEXT NOT NULL,
            details_json TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            fingerprint TEXT
        )
    """)

    connection.execute("""
        INSERT INTO alerts (
            alert_type, severity, source_ip,
            username, event_time, description
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        "BRUTE_FORCE",
        "HIGH",
        "192.0.2.10",
        "admin",
        "2026-12-19 10:30:00",
        "Existing V2 alert"
    ))

    connection.commit()
    connection.close()

    # Migrate the existing database.
    initialize_database(db_path)

    # Verify that the old record was preserved.
    alerts = get_alerts(db_path=db_path)

    assert len(alerts) == 1
    assert alerts[0]["id"] == 1
    assert alerts[0]["alert_type"] == "BRUTE_FORCE"
    assert alerts[0]["source_ip"] == "192.0.2.10"

    # Verify that the migrated database accepts Wazuh events.
    new_id = save_alert(
        alert_type="WAZUH_AUTH_FAILURE",
        severity="LOW",
        source_ip=None,
        username="khushii_29",
        event_time="2026-12-20 21:58:15",
        description="Wazuh authentication failure",
        source_event_id="migration-test-001",
        db_path=db_path
    )

    assert new_id is not None
    assert len(get_alerts(db_path=db_path)) == 2
