import pytest

from endpoint_monitoring.journal_collector import normalize_journal_event


def make_journal_event(message, timestamp="1797859878875008"):
    return {
        "__REALTIME_TIMESTAMP": timestamp,
        "_HOSTNAME": "test-host",
        "_COMM": "sudo",
        "_PID": "1234",
        "_UID": "1000",
        "SYSLOG_IDENTIFIER": "sudo",
        "MESSAGE": message
    }


def test_normalize_session_opened(monkeypatch):
    class User:
        pw_name = "testuser"

    monkeypatch.setattr(
        "endpoint_monitoring.journal_collector.pwd.getpwuid",
        lambda uid: User()
    )

    event = make_journal_event(
        "pam_unix(sudo:session): session opened for user root(uid=0) by (uid=1000)"
    )

    result = normalize_journal_event(event)

    assert result["event_type"] == "session_opened"
    assert result["username"] == "testuser"


def test_normalize_session_closed(monkeypatch):
    class User:
        pw_name = "testuser"

    monkeypatch.setattr(
        "endpoint_monitoring.journal_collector.pwd.getpwuid",
        lambda uid: User()
    )

    event = make_journal_event(
        "pam_unix(sudo:session): session closed for user root"
    )

    result = normalize_journal_event(event)

    assert result["event_type"] == "session_closed"
    assert result["username"] == "testuser"


def test_normalize_sudo_command():
    event = make_journal_event(
        "testuser : TTY=pts/0 ; PWD=/home/testuser ; USER=root ; COMMAND=/usr/bin/id"
    )

    result = normalize_journal_event(event)

    assert result["event_type"] == "sudo_command"
    assert result["username"] == "testuser"


def test_normalize_authentication_failure():
    event = make_journal_event(
        "pam_unix(sudo:auth): authentication failure; "
        "logname=testuser uid=1000 euid=0 tty=/dev/pts/0 user=root"
    )

    result = normalize_journal_event(event)

    assert result["event_type"] == "auth_failure"
    assert result["username"] == "testuser"
def test_authentication_failure_falls_back_to_uid(monkeypatch):
    class User:
        pw_name = "fallback_user"

    monkeypatch.setattr(
        "endpoint_monitoring.journal_collector.pwd.getpwuid",
        lambda uid: User()
    )

    event = make_journal_event(
        "pam_unix(sudo:auth): authentication failure; "
        "logname= uid=1000 euid=0 user=root"
    )

    result = normalize_journal_event(event)

    assert result["username"] == "fallback_user"

def test_invalid_timestamp_raises_error():
    event = make_journal_event(
        "pam_unix(sudo:session): session opened for user root(uid=0)",
        timestamp="invalid"
    )

    with pytest.raises(ValueError, match="Invalid journal timestamp"):
        normalize_journal_event(event)


def test_unsupported_event_returns_none():
    event = make_journal_event("This is an unrelated journal message.")

    assert normalize_journal_event(event) is None

def test_read_recent_journal_events(monkeypatch):
    import json
    from types import SimpleNamespace
    from endpoint_monitoring.journal_collector import read_recent_journal_events

    raw_event = make_journal_event(
        "testuser : TTY=pts/0 ; PWD=/home/testuser ; USER=root ; COMMAND=/usr/bin/id"
    )

    monkeypatch.setattr(
        "endpoint_monitoring.journal_collector.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(
            stdout=json.dumps(raw_event) + "\n"
        )
    )

    events = read_recent_journal_events(limit=10)

    assert len(events) == 1
    assert events[0]["event_type"] == "sudo_command"
    assert events[0]["username"] == "testuser"


def test_read_recent_journal_events_skips_invalid_json(monkeypatch):
    from types import SimpleNamespace
    from endpoint_monitoring.journal_collector import read_recent_journal_events

    monkeypatch.setattr(
        "endpoint_monitoring.journal_collector.subprocess.run",
        lambda *args, **kwargs: SimpleNamespace(
            stdout="invalid json\n"
        )
    )

    assert read_recent_journal_events(limit=10) == []


def test_read_recent_journal_events_rejects_invalid_limit():
    from endpoint_monitoring.journal_collector import read_recent_journal_events

    with pytest.raises(ValueError):
        read_recent_journal_events(limit=0)
