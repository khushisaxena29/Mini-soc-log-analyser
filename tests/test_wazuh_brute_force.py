from datetime import datetime, timedelta
import pytest

from wazuh_integration.brute_force import detect_brute_force



def make_event(
    event_id,
    seconds,
    username="khushii_29",
    agent="mini-soc-wsl-01",
    source_ip=None,
    pid=7799
):
    base_time = datetime.fromisoformat(
        "2026-12-20T21:58:00+05:30"
    )

    timestamp = (
        base_time + timedelta(seconds=seconds)
    ).isoformat()

    return {
        "source_event_id": event_id,
        "event_time": timestamp,
        "event_action": "authentication-failure",
        "event_outcome": "failure",
        "username": username,
        "agent": agent,
        "source_ip": source_ip,
        "process_pid": pid
    }



def test_single_failure_has_low_severity():
    events = [make_event("e1", 0)]

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "LOW"
    assert alerts[0]["max_attempts"] == 1


@pytest.mark.parametrize("count", [2, 4])
def test_two_to_four_failures_have_medium_severity(count):
    events = [
        make_event(f"e{i}", i * 5)
        for i in range(count)
    ]

    alerts = detect_brute_force(events)

    assert alerts[0]["severity"] == "MEDIUM"
    assert alerts[0]["max_attempts"] == count


def test_five_failures_have_high_severity():
    events = [
        make_event(f"e{i}", i * 5)
        for i in range(5)
    ]

    alerts = detect_brute_force(events)

    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["max_attempts"] == 5


def test_exact_60_second_boundary_is_included():
    events = [
        make_event("e1", 0),
        make_event("e2", 60)
    ]

    alerts = detect_brute_force(events)

    assert alerts[0]["max_attempts"] == 2
    assert alerts[0]["severity"] == "MEDIUM"


def test_attempts_outside_60_second_window_are_not_grouped():
    events = [
        make_event("e1", 0),
        make_event("e2", 61)
    ]

    alerts = detect_brute_force(events)

    assert alerts[0]["max_attempts"] == 1
    assert alerts[0]["severity"] == "LOW"


def test_different_users_are_separated_without_source_ip():
    events = [
        make_event("e1", 0, username="khushii_29"),
        make_event("e2", 5, username="admin")
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 2
    assert all(a["max_attempts"] == 1 for a in alerts)


def test_different_source_ips_are_separated():
    events = [
        make_event("e1", 0, source_ip="192.0.2.10"),
        make_event("e2", 5, source_ip="192.0.2.20")
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 2


def test_same_pid_can_have_distinct_failures():
    events = [
        make_event("e1", 0, pid=7799),
        make_event("e2", 5, pid=7799)
    ]

    alerts = detect_brute_force(events)

    assert alerts[0]["max_attempts"] == 2


def test_duplicate_event_ids_are_counted_once():
    event = make_event("e1", 0)

    alerts = detect_brute_force([event, event.copy()])

    assert alerts[0]["max_attempts"] == 1


def test_unsorted_events_are_processed_correctly():
    events = [
        make_event("e3", 30),
        make_event("e1", 0),
        make_event("e2", 15)
    ]

    alerts = detect_brute_force(events)

    assert alerts[0]["max_attempts"] == 3
    assert alerts[0]["severity"] == "MEDIUM"


def test_successful_authentication_is_ignored():
    event = make_event("e1", 0)
    event["event_outcome"] = "success"
    event["event_action"] = "sudo"

    assert detect_brute_force([event]) == []
