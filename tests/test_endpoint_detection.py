from datetime import datetime, timezone, timedelta

from endpoint_monitoring.detection_rules import (
    detect_repeated_sudo_auth_failures,
)


def make_auth_failure(username, hostname, seconds_ago, cursor=None):
    timestamp = datetime.now(timezone.utc) - timedelta(
        seconds=seconds_ago
    )

    return {
        "hostname": hostname,
        "event_type": "auth_failure",
        "username": username,
        "journal_cursor": cursor,
        "event_time": timestamp.isoformat(),
        "description": (
            "pam_unix(sudo:auth): authentication failure; "
            "logname=testuser uid=1000 euid=0"
        ),
    }



def test_detects_three_sudo_authentication_failures():
    events = [
        make_auth_failure("testuser", "linux-host", 30),
        make_auth_failure("testuser", "linux-host", 20),
        make_auth_failure("testuser", "linux-host", 10),
    ]

    alerts = detect_repeated_sudo_auth_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["username"] == "testuser"
    assert alerts[0]["hostname"] == "linux-host"
    assert alerts[0]["failed_attempts"] == 3
    assert alerts[0]["severity"] == "MEDIUM"
def test_detects_high_severity_after_five_failures():
    events = [
        make_auth_failure("testuser", "linux-host", 40),
        make_auth_failure("testuser", "linux-host", 30),
        make_auth_failure("testuser", "linux-host", 20),
        make_auth_failure("testuser", "linux-host", 10),
        make_auth_failure("testuser", "linux-host", 5),
    ]

    alerts = detect_repeated_sudo_auth_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 5
    assert alerts[0]["severity"] == "HIGH"
def test_ignores_sudo_incorrect_password_summary():
    events = [
        make_auth_failure("testuser", "linux-host", 30),
        make_auth_failure("testuser", "linux-host", 20),
        {
            "hostname": "linux-host",
            "event_type": "auth_failure",
            "username": "testuser",
            "event_time": (
                datetime.now(timezone.utc) - timedelta(seconds=10)
            ).isoformat(),
            "description": "testuser : 1 incorrect password attempt",
        },
    ]

    alerts = detect_repeated_sudo_auth_failures(events)

    assert alerts == []
def test_includes_failures_exactly_60_seconds_apart():
    base_time = datetime.now(timezone.utc)

    events = [
        make_auth_failure("testuser", "linux-host", 0),
        make_auth_failure("testuser", "linux-host", 0),
        make_auth_failure("testuser", "linux-host", 0),
    ]

    events[0]["event_time"] = base_time.isoformat()
    events[1]["event_time"] = (
        base_time + timedelta(seconds=30)
    ).isoformat()
    events[2]["event_time"] = (
        base_time + timedelta(seconds=60)
    ).isoformat()

    alerts = detect_repeated_sudo_auth_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 3
    assert alerts[0]["severity"] == "MEDIUM"
def test_ignores_failures_outside_60_second_window():
    events = [
        make_auth_failure("testuser", "linux-host", 90),
        make_auth_failure("testuser", "linux-host", 45),
        make_auth_failure("testuser", "linux-host", 20),
    ]

    alerts = detect_repeated_sudo_auth_failures(events)

    assert alerts == []
def test_does_not_combine_failures_from_different_hosts():
    events = [
        make_auth_failure("testuser", "host-A", 30),
        make_auth_failure("testuser", "host-A", 20),
        make_auth_failure("testuser", "host-B", 15),
        make_auth_failure("testuser", "host-B", 10),
    ]

    alerts = detect_repeated_sudo_auth_failures(events)

    assert alerts == []
def test_does_not_combine_failures_from_different_users():
    events = [
        make_auth_failure("user_A", "linux-host", 30),
        make_auth_failure("user_A", "linux-host", 20),
        make_auth_failure("user_B", "linux-host", 15),
        make_auth_failure("user_B", "linux-host", 10),
    ]

    alerts = detect_repeated_sudo_auth_failures(events)

    assert alerts == []

def test_ignores_duplicate_journal_cursors():
    events = [
        make_auth_failure("testuser", "linux-host", 30, "cursor-1"),
        make_auth_failure("testuser", "linux-host", 20, "cursor-1"),
        make_auth_failure("testuser", "linux-host", 10, "cursor-1"),
    ]

    alerts = detect_repeated_sudo_auth_failures(events)

    assert alerts == []


def test_detects_unique_events_after_ignoring_duplicates():
    events = [
        make_auth_failure("testuser", "linux-host", 30, "cursor-1"),
        make_auth_failure("testuser", "linux-host", 25, "cursor-1"),
        make_auth_failure("testuser", "linux-host", 20, "cursor-2"),
        make_auth_failure("testuser", "linux-host", 10, "cursor-3"),
    ]

    alerts = detect_repeated_sudo_auth_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 3
    assert alerts[0]["severity"] == "MEDIUM"


def test_ignores_invalid_or_timezone_naive_timestamps():
    events = [
        make_auth_failure("testuser", "linux-host", 30),
        make_auth_failure("testuser", "linux-host", 20),
        make_auth_failure("testuser", "linux-host", 10),
    ]

    events[2]["event_time"] = "invalid-timestamp"

    alerts = detect_repeated_sudo_auth_failures(events)

    assert alerts == []
