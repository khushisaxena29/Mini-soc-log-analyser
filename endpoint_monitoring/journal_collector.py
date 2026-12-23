import json
import pwd
import subprocess
from datetime import datetime, timezone


def normalize_journal_event(raw_event):
    """Convert a raw systemd journal record into a normalized endpoint event."""

    if not isinstance(raw_event, dict):
        raise ValueError("Journal event must be a dictionary.")

    message = raw_event.get("MESSAGE", "")
    identifier = raw_event.get("SYSLOG_IDENTIFIER", "")
    process = raw_event.get("_COMM", "")

    if not isinstance(message, str):
        message = str(message)

    if identifier != "sudo":
        return None

    event_type = None

    if "authentication failure" in message.lower():
        event_type = "auth_failure"

    elif "incorrect password attempt" in message.lower():
        event_type = "auth_failure"

    elif "session opened" in message.lower():
        event_type = "session_opened"

    elif "session closed" in message.lower():
        event_type = "session_closed"

    elif "COMMAND=" in message:
        event_type = "sudo_command"

    if event_type is None:
        return None

    raw_timestamp = raw_event.get("__REALTIME_TIMESTAMP")

    try:
        timestamp = datetime.fromtimestamp(
            int(raw_timestamp) / 1_000_000,
            tz=timezone.utc
        )
    except (TypeError, ValueError, OverflowError, OSError):
        raise ValueError("Invalid journal timestamp.") from None

    pid = raw_event.get("_PID")

    try:
        pid = int(pid) if pid is not None else None
    except (TypeError, ValueError):
        pid = None

    uid = raw_event.get("_UID")

    hostname = raw_event.get("_HOSTNAME", "unknown")

    if not isinstance(hostname, str) or not hostname:
        hostname = "unknown"
    username = None

    username = None

    if " : " in message:
        username = message.split(" : ", 1)[0].strip()

    elif "logname=" in message:
        for token in message.replace(";", " ").split():
            if token.startswith("logname="):
                value = token.split("=", 1)[1]
                if value:
                    username = value
                break

    if username is None and uid is not None:
        try:
            username = pwd.getpwuid(int(uid)).pw_name
        except (KeyError, TypeError, ValueError):
            username = None
    return {
        "hostname": hostname,
        "journal_cursor": raw_event.get("__CURSOR"),
	"event_type": event_type,
        "username": username,
        "process": process or identifier,
        "process_pid": pid,
        "event_time": timestamp.isoformat(),
        "event_epoch": timestamp.timestamp(),
        "description": message,
        "details": {
            "identifier": identifier,
            "uid": uid,
            "raw_event": raw_event
        }
    }
def read_recent_journal_events(limit=100):
    """Read and normalize recent sudo events from the systemd journal."""

    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        raise ValueError("limit must be a positive integer.")

    command = [
        "journalctl",
        "-n", str(limit),
        "-o", "json",
        "--no-pager",
        "SYSLOG_IDENTIFIER=sudo"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True
    )

    normalized_events = []

    for line in result.stdout.splitlines():
        if not line.strip():
            continue

        try:
            raw_event = json.loads(line)
        except json.JSONDecodeError:
            continue

        event = normalize_journal_event(raw_event)

        if event is not None:
            normalized_events.append(event)

    return normalized_events
