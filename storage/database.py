
import sqlite3
import hashlib
import json
import math

from datetime import datetime, timezone
from pathlib import Path


DATABASE_PATH = Path("data/soc_alerts.db")


def initialize_database(db_path=DATABASE_PATH):
    """Create or safely migrate the SOC database."""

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
                "source_ip" in schema
                and schema["source_ip"][3] == 1
            )

            if source_ip_not_null or "source_ip" not in schema:

                # Rebuild old V2 table while preserving existing records.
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
                    ALTER TABLE alerts_new
                    RENAME TO alerts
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

        # Prevent duplicate alert fingerprints.
        cursor.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_alert_fingerprint
            ON alerts(fingerprint)
            WHERE fingerprint IS NOT NULL
        """)

        # Prevent duplicate Wazuh findings in the alerts table.
        cursor.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_alert_source_event_id
            ON alerts(source_event_id)
            WHERE source_event_id IS NOT NULL
        """)

        # Persistent authentication history for cross-batch detection.
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS wazuh_auth_events (
                source_event_id TEXT PRIMARY KEY,
                agent TEXT NOT NULL,
                username TEXT,
                source_ip TEXT,
                process TEXT,
                process_pid INTEGER,
                event_time TEXT NOT NULL,
                event_epoch REAL NOT NULL,
                description TEXT
            )
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_wazuh_auth_events_epoch
            ON wazuh_auth_events(event_epoch)
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_wazuh_auth_events_identity_time
            ON wazuh_auth_events(
                agent, username, source_ip, event_epoch
            )
        """)

        # Persistent Linux endpoint telemetry.
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS endpoint_events (
                event_id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT,
                process TEXT,
                process_pid INTEGER,
                event_time TEXT NOT NULL,
                event_epoch REAL NOT NULL,
                description TEXT NOT NULL,
                details_json TEXT
            )
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_endpoint_events_epoch
            ON endpoint_events(event_epoch)
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_endpoint_events_type_time
            ON endpoint_events(event_type, event_epoch)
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


def save_authentication_event(event, db_path=DATABASE_PATH):
    """Save a distinct Wazuh authentication failure."""

    if not isinstance(event, dict):
        raise ValueError("Event must be a dictionary.")

    event_id = event.get("source_event_id")
    agent = event.get("agent")
    raw_timestamp = event.get("event_time")

    if not isinstance(event_id, str) or not event_id.strip():
        raise ValueError("Missing event ID.")

    if not isinstance(agent, str) or not agent.strip():
        raise ValueError("Missing agent name.")

    if (
        event.get("event_action") != "authentication-failure"
        or event.get("event_outcome") != "failure"
    ):
        raise ValueError("Event is not a failed authentication.")

    try:
        if isinstance(raw_timestamp, datetime):
            timestamp = raw_timestamp

        elif isinstance(raw_timestamp, str) and raw_timestamp.strip():
            timestamp = datetime.fromisoformat(
                raw_timestamp.strip().replace("Z", "+00:00")
            )

        else:
            raise ValueError()

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        event_epoch = timestamp.timestamp()

        event_time = timestamp.astimezone(
            timezone.utc
        ).isoformat()

    except (ValueError, TypeError, OverflowError, OSError):
        raise ValueError("Invalid event timestamp.") from None

    if not math.isfinite(event_epoch):
        raise ValueError("Invalid event timestamp.")

    process_pid = event.get("process_pid")

    if process_pid is not None:
        if isinstance(process_pid, bool):
            raise ValueError("Invalid process PID.")

        try:
            process_pid = int(process_pid)
        except (ValueError, TypeError):
            raise ValueError("Invalid process PID.") from None

        if process_pid < 0:
            raise ValueError("Invalid process PID.")

    for field in ("username", "source_ip", "process", "description"):
        value = event.get(field)

        if value is not None and not isinstance(value, str):
            raise ValueError(f"Invalid {field} value.")

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(db_path)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT OR IGNORE INTO wazuh_auth_events (
                source_event_id,
                agent,
                username,
                source_ip,
                process,
                process_pid,
                event_time,
                event_epoch,
                description
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event_id.strip(),
            agent.strip(),
            event.get("username"),
            event.get("source_ip"),
            event.get("process"),
            process_pid,
            event_time,
            event_epoch,
            event.get("description")
        ))

        connection.commit()

        return cursor.rowcount == 1

    finally:
        connection.close()


def get_authentication_events_since(
    since_epoch,
    db_path=DATABASE_PATH
):
    """Retrieve stored authentication failures since a UTC epoch."""

    if (
        isinstance(since_epoch, bool)
        or not isinstance(since_epoch, (int, float))
    ):
        raise ValueError("since_epoch must be a numeric timestamp.")

    if not math.isfinite(since_epoch):
        raise ValueError("since_epoch must be finite.")

    db_path = Path(db_path)

    if not db_path.exists():
        return []

    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT *
            FROM wazuh_auth_events
            WHERE event_epoch >= ?
            ORDER BY event_epoch ASC, source_event_id ASC
        """, (since_epoch,))

        return [
            dict(row)
            for row in cursor.fetchall()
        ]

    finally:
        connection.close()



def save_endpoint_event(event, db_path=DATABASE_PATH):
    """Persist a normalized Linux endpoint event with deduplication."""

    if not isinstance(event, dict):
        raise ValueError("Event must be a dictionary.")

    required_fields = (
        "hostname",
        "event_type",
        "event_time",
        "event_epoch",
        "description"
    )

    for field in required_fields:
        if field not in event:
            raise ValueError(f"Missing required field: {field}")

    hostname = event["hostname"]
    event_type = event["event_type"]
    event_time = event["event_time"]
    event_epoch = event["event_epoch"]
    description = event["description"]

    if not all(isinstance(value, str) and value.strip()
               for value in (hostname, event_type, event_time, description)):
        raise ValueError("Invalid endpoint event string field.")

    if (
        isinstance(event_epoch, bool)
        or not isinstance(event_epoch, (int, float))
        or not math.isfinite(event_epoch)
    ):
        raise ValueError("Invalid event epoch.")

    process_pid = event.get("process_pid")

    if process_pid is not None:
        if isinstance(process_pid, bool):
            raise ValueError("Invalid process PID.")

        if not isinstance(process_pid, int) or process_pid < 0:
            raise ValueError("Invalid process PID.")

    username = event.get("username")
    process = event.get("process")

    if username is not None and not isinstance(username, str):
        raise ValueError("Invalid username.")

    if process is not None and not isinstance(process, str):
        raise ValueError("Invalid process.")

    details_json = json.dumps(
        event.get("details", {}),
        sort_keys=True,
        default=str
    )

    journal_cursor = event.get("journal_cursor")

    if journal_cursor is not None:
        if not isinstance(journal_cursor, str) or not journal_cursor.strip():
            raise ValueError("Invalid journal cursor.")

    identity = {
        "hostname": hostname,
        "event_type": event_type,
        "event_time": event_time,
        "process_pid": process_pid,
        "description": description
    }

    if journal_cursor is not None:
        identity["journal_cursor"] = journal_cursor

    event_id = hashlib.sha256(
        json.dumps(identity, sort_keys=True).encode("utf-8")
    ).hexdigest()

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(db_path)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT OR IGNORE INTO endpoint_events (
                event_id,
                hostname,
                event_type,
                username,
                process,
                process_pid,
                event_time,
                event_epoch,
                description,
                details_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event_id,
            hostname,
            event_type,
            username,
            process,
            process_pid,
            event_time,
            event_epoch,
            description,
            details_json
        ))

        connection.commit()

        return cursor.rowcount == 1

    finally:
        connection.close()

def get_endpoint_events(
    limit=100,
    event_type=None,
    db_path=DATABASE_PATH,
    since_epoch=None
):
    """Retrieve stored endpoint events, newest first."""

    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        raise ValueError("limit must be a positive integer.")

    if event_type is not None:
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("event_type must be a non-empty string.")

    if since_epoch is not None:
        if (
            isinstance(since_epoch, bool)
            or not isinstance(since_epoch, (int, float))
            or not math.isfinite(since_epoch)
        ):
            raise ValueError("since_epoch must be a finite numeric timestamp.")

    db_path = Path(db_path)

    if not db_path.exists():
        return []

    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row

    try:
        cursor = connection.cursor()

        query = "SELECT * FROM endpoint_events WHERE 1=1"
        params = []

        if event_type is not None:
            query += " AND event_type = ?"
            params.append(event_type)

        if since_epoch is not None:
            query += " AND event_epoch >= ?"
            params.append(since_epoch)

        query += " ORDER BY event_epoch DESC, event_id ASC LIMIT ?"
        params.append(limit)

        cursor.execute(query, params)

        return [dict(row) for row in cursor.fetchall()]

    finally:
        connection.close()


if __name__ == "__main__":
    initialize_database()
    print("SOC database initialized successfully.")
