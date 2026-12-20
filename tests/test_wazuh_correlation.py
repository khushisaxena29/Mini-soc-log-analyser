from wazuh_integration.correlation import (
    correlate_authentication_failures
)


def make_event(event_id, message, pid=7799, timestamp="2026-12-20T21:58:00"):
    return {
        "source_event_id": event_id,
        "event_time": timestamp,
        "event_action": "authentication-failure",
        "event_outcome": "failure",
        "username": "khushii_29",
        "agent": "mini-soc-wsl-01",
        "process": "sudo",
        "process_pid": pid,
        "description": message
    }


def test_related_pam_messages_are_not_counted_as_attempts():
    events = [
        make_event(
            "event-001",
            "pam_unix(sudo:auth): authentication failure"
        ),
        make_event(
            "event-002",
            "pam_unix(sudo:auth): conversation failed"
        ),
        make_event(
            "event-003",
            "pam_unix(sudo:auth): auth could not identify password"
        ),
        make_event(
            "event-004",
            "khushii_29 : 1 incorrect password attempt"
        ),
        make_event(
            "event-005",
            "pam_unix(sudo:auth): authentication failure",
            timestamp="2026-12-20T21:58:15"
        )
    ]

    result = correlate_authentication_failures(events)

    assert len(result) == 2
    assert {
        event["source_event_id"] for event in result
    } == {"event-001", "event-005"}


def test_same_pid_can_have_multiple_real_failures():
    events = [
        make_event("event-101", "pam_unix(sudo:auth): authentication failure"),
        make_event(
            "event-102",
            "pam_unix(sudo:auth): authentication failure",
            timestamp="2026-12-20T21:58:15"
        )
    ]

    result = correlate_authentication_failures(events)

    assert len(result) == 2


def test_duplicate_event_id_is_counted_once():
    event = make_event(
        "event-201",
        "pam_unix(sudo:auth): authentication failure"
    )

    result = correlate_authentication_failures([event, event.copy()])

    assert len(result) == 1


def test_successful_authentication_is_ignored():
    event = make_event(
        "event-301",
        "sudo authentication successful"
    )

    event["event_action"] = "sudo"
    event["event_outcome"] = "success"

    result = correlate_authentication_failures([event])

    assert result == []


def test_distinct_users_and_agents_are_preserved():
    first = make_event(
        "event-401",
        "pam_unix(sudo:auth): authentication failure"
    )

    second = make_event(
        "event-402",
        "pam_unix(sudo:auth): authentication failure"
    )

    second["username"] = "admin"
    second["agent"] = "another-linux-agent"

    result = correlate_authentication_failures([first, second])

    assert len(result) == 2
