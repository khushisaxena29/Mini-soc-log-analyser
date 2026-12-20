
import sqlite3
import hashlib
import json
from pathlib import Path


DATABASE_PATH = Path("data/soc_alerts.db")


def initialize_database(db_path=DATABASE_PATH):
    """Create or safely migrate the alerts database."""

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(db_path)

    try:
        cursor = connection.cursor()
        cursor.execute("BEGIN")

        cursor.execute("""
            SELECT name
            FROM sqlite_master
            WHERE type = 'table' AND name = 'alerts'
        """)

        table_exists = cursor.fetchone() is not None

        if not table_exists:
            cursor.execute("""
                CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    source_ip TEXT,
                    username TEXT,
                    event_time TEXT NOT NULL,
                    description TEXT NOT NULL,
                    details_json TEXT,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    fingerprint TEXT,
                    source_event_id TEXT
                )
            """)

        else:
            cursor.execute("PRAGMA table_info(alerts)")
            schema = {
                row[1]: row for row in cursor.fetchall()
            }

            source_ip_not_null = (
                "source_ip" in schema and schema["source_ip"][3] == 1
            )

            if source_ip_not_null or "source_ip" not in schema:
                # Rebuild the old table to make source_ip nullable.
                cursor.execute("""
                    CREATE TABLE alerts_new (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        alert_type TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        source_ip TEXT,
                        username TEXT,
                        event_time TEXT NOT NULL,
                        description TEXT NOT NULL,
                        details_json TEXT,
                        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                        fingerprint TEXT,
                        source_event_id TEXT
                    )
                """)

                new_columns = [
                    "id",
                    "alert_type",
                    "severity",
                    "source_ip",
                    "username",
                    "event_time",
                    "description",
                    "details_json",
                    "created_at",
                    "fingerprint",
                    "source_event_id"
                ]

                select_columns = []

                for column in new_columns:
                    if column in schema:
                        select_columns.append(column)
                    elif column == "created_at":
                        select_columns.append("CURRENT_TIMESTAMP")
                    else:
                        select_columns.append("NULL")

                cursor.execute(f"""
                    INSERT INTO alerts_new (
                        {", ".join(new_columns)}
                    )
                    SELECT
                        {", ".join(select_columns)}
                    FROM alerts
                """)

                cursor.execute("DROP TABLE alerts")
                cursor.execute("""
                    ALTER TABLE alerts_new RENAME TO alerts
                """)

            else:
                if "fingerprint" not in schema:
                    cursor.execute("""
                        ALTER TABLE alerts
                        ADD COLUMN fingerprint TEXT
                    """)

                if "source_event_id" not in schema:
                    cursor.execute("""
                        ALTER TABLE alerts
                        ADD COLUMN source_event_id TEXT
                    """)

        # Prevent duplicate fingerprints.
        cursor.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_alert_fingerprint
            ON alerts(fingerprint)
            WHERE fingerprint IS NOT NULL
        """)

        # Prevent duplicate Wazuh events.
        cursor.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_alert_source_event_id
            ON alerts(source_event_id)
            WHERE source_event_id IS NOT NULL
        """)

        connection.commit()

    except Exception:
        connection.rollback()
        raise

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
    db_path=DATABASE_PATH,
    source_event_id=None
):
    """Save an alert with fingerprint and Wazuh event deduplication."""

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    fingerprint_data = {
        "alert_type": alert_type,
        "source_ip": source_ip,
        "username": username,
        "event_time": event_time,
        "details_json": details_json
    }

    # Include the Wazuh event ID when available.
    # Existing V2 fingerprint behaviour remains unchanged otherwise.
    if source_event_id is not None:
        fingerprint_data["source_event_id"] = source_event_id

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
                fingerprint,
                source_event_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert_type,
            severity,
            source_ip,
            username,
            event_time,
            description,
            details_json,
            fingerprint,
            source_event_id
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
