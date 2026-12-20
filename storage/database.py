import sqlite3
import hashlib
import json
from pathlib import Path


# Database location
DATABASE_PATH = Path("data/soc_alerts.db")


def initialize_database(db_path=DATABASE_PATH):
    """Create the database and prepare the alerts table."""

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(db_path)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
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

        # Check whether an existing database needs migration
        cursor.execute("PRAGMA table_info(alerts)")
        columns = [column[1] for column in cursor.fetchall()]

        if "fingerprint" not in columns:
            cursor.execute("""
                ALTER TABLE alerts
                ADD COLUMN fingerprint TEXT
            """)

        # Prevent duplicate fingerprints
        cursor.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_alert_fingerprint
            ON alerts(fingerprint)
            WHERE fingerprint IS NOT NULL
        """)

        connection.commit()

    finally:
        connection.close()
def save_alert(
    alert_type,
    severity,
    source_ip,
    event_time,
    description,
    username=None,
    details_json=None,
    db_path=DATABASE_PATH
):
    """Save an alert while preventing duplicate records."""

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    # Generate a unique fingerprint for this alert
    fingerprint_data = {
        "alert_type": alert_type,
        "source_ip": source_ip,
        "username": username,
        "event_time": event_time,
        "details_json": details_json
    }

    fingerprint_string = json.dumps(
        fingerprint_data,
        sort_keys=True
    )

    fingerprint = hashlib.sha256(
        fingerprint_string.encode("utf-8")
    ).hexdigest()

    connection = sqlite3.connect(db_path)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT OR IGNORE INTO alerts (
                alert_type,
                severity,
                source_ip,
                username,
                event_time,
                description,
                details_json,
                fingerprint
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert_type,
            severity,
            source_ip,
            username,
            event_time,
            description,
            details_json,
            fingerprint
        ))

        connection.commit()

        if cursor.rowcount == 0:
            return None

        return cursor.lastrowid

    finally:
        connection.close()
def get_alerts(limit=100, severity=None, db_path=DATABASE_PATH):
    """Retrieve the latest alerts, optionally filtered by severity."""

    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
        raise ValueError("Limit must be a positive integer.")

    if severity is not None:
        severity = severity.upper()

        if severity not in ("LOW", "MEDIUM", "HIGH"):
            raise ValueError("Invalid severity level.")

    db_path = Path(db_path)

    if not db_path.exists():
        return []

    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row

    try:
        cursor = connection.cursor()

        if severity:
            cursor.execute("""
                SELECT *
                FROM alerts
                WHERE severity = ?
                ORDER BY id DESC
                LIMIT ?
            """, (severity, limit))

        else:
            cursor.execute("""
                SELECT *
                FROM alerts
                ORDER BY id DESC
                LIMIT ?
            """, (limit,))

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()
if __name__ == "__main__":
    initialize_database()
    print("SOC database initialized successfully.")
