from datetime import datetime, timedelta

from detection_engine.detection_rules import (
    detect_brute_force,
    detect_success_after_failures
)


def create_event(timestamp, user, ip, status):
    return {
        "timestamp": timestamp,
        "user": user,
        "ip": ip,
        "status": status
    }


# TEST 1: High severity brute-force detection
def test_detect_high_severity_brute_force():
    start = datetime(2026, 12, 19, 10, 0, 0)

    events = [
        create_event(
            start + timedelta(seconds=i * 10),
            "admin",
            "192.168.1.10",
            "FAILED"
        )
        for i in range(5)
    ]

    alerts = detect_brute_force(events)

    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["max_attempts"] == 5


# TEST 2: Medium severity brute-force detection
def test_detect_medium_severity_brute_force():
    start = datetime(2026, 12, 19, 10, 0, 0)

    events = [
        create_event(start, "admin", "192.168.1.10", "FAILED"),
        create_event(
            start + timedelta(seconds=10),
            "admin",
            "192.168.1.10",
            "FAILED"
        )
    ]

    alerts = detect_brute_force(events)

    assert alerts[0]["severity"] == "MEDIUM"
    assert alerts[0]["max_attempts"] == 2


# TEST 3: Successful login after three failures
def test_detect_success_after_three_failures():
    start = datetime(2026, 12, 19, 10, 0, 0)

    events = [
        create_event(
            start + timedelta(seconds=i * 30),
            "admin",
            "192.168.1.20",
            "FAILED"
        )
        for i in range(3)
    ]

    events.append(
        create_event(
            start + timedelta(minutes=2),
            "admin",
            "192.168.1.20",
            "SUCCESS"
        )
    )

    alerts = detect_success_after_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 3


# TEST 4: No alert for successful login without failures
def test_no_alert_for_success_only():
    events = [
        create_event(
            datetime(2026, 12, 19, 10, 0, 0),
            "admin",
            "192.168.1.30",
            "SUCCESS"
        )
    ]

    alerts = detect_success_after_failures(events)

    assert len(alerts) == 0


# TEST 5: Exactly 60 seconds must be included
def test_brute_force_includes_exact_60_second_window():
    events = [
        create_event(
            datetime(2026, 12, 19, 10, 0, 0),
            "admin",
            "192.0.2.10",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 1, 0),
            "admin",
            "192.0.2.10",
            "FAILED"
        )
    ]

    alerts = detect_brute_force(events)

    assert alerts[0]["max_attempts"] == 2
    assert alerts[0]["severity"] == "MEDIUM"


# TEST 6: More than 60 seconds must be excluded
def test_brute_force_excludes_attempts_outside_60_seconds():
    events = [
        create_event(
            datetime(2026, 12, 19, 10, 0, 0),
            "admin",
            "192.0.2.20",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 1, 1),
            "admin",
            "192.0.2.20",
            "FAILED"
        )
    ]

    alerts = detect_brute_force(events)

    assert alerts[0]["max_attempts"] == 1
    assert alerts[0]["severity"] == "LOW"


# TEST 7: Different IPs must be tracked independently
def test_brute_force_separates_multiple_ips():
    events = [
        create_event(
            datetime(2026, 12, 19, 10, 0, 0),
            "admin",
            "192.0.2.30",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 0, 10),
            "admin",
            "192.0.2.30",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 0, 5),
            "admin",
            "192.0.2.40",
            "FAILED"
        )
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 2

    results = {alert["ip"]: alert for alert in alerts}

    assert results["192.0.2.30"]["max_attempts"] == 2
    assert results["192.0.2.30"]["severity"] == "MEDIUM"

    assert results["192.0.2.40"]["max_attempts"] == 1
    assert results["192.0.2.40"]["severity"] == "LOW"


# TEST 8: Failures outside five minutes must not trigger an alert
def test_no_alert_for_failures_outside_five_minute_window():
    events = [
        create_event(
            datetime(2026, 12, 19, 10, 0, 0),
            "admin",
            "192.0.2.50",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 1, 0),
            "admin",
            "192.0.2.50",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 2, 0),
            "admin",
            "192.0.2.50",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 8, 0),
            "admin",
            "192.0.2.50",
            "SUCCESS"
        )
    ]

    alerts = detect_success_after_failures(events)

    assert len(alerts) == 0


# TEST 9: Exactly five minutes must be included
def test_success_after_failures_at_exact_five_minute_boundary():
    events = [
        create_event(
            datetime(2026, 12, 19, 10, 0, 0),
            "admin",
            "192.0.2.60",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 2, 0),
            "admin",
            "192.0.2.60",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 4, 0),
            "admin",
            "192.0.2.60",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 5, 0),
            "admin",
            "192.0.2.60",
            "SUCCESS"
        )
    ]

    alerts = detect_success_after_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 3


# TEST 10: Different users must be tracked independently
def test_success_detection_separates_different_users():
    events = [
        create_event(
            datetime(2026, 12, 19, 10, 0, 0),
            "admin",
            "192.0.2.70",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 1, 0),
            "admin",
            "192.0.2.70",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 2, 0),
            "root",
            "192.0.2.70",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 3, 0),
            "root",
            "192.0.2.70",
            "SUCCESS"
        )
    ]

    alerts = detect_success_after_failures(events)

    assert len(alerts) == 0


# TEST 11: Unsorted timestamps must be handled correctly
def test_success_detection_handles_unsorted_timestamps():
    events = [
        create_event(
            datetime(2026, 12, 19, 10, 3, 0),
            "admin",
            "192.0.2.80",
            "SUCCESS"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 1, 0),
            "admin",
            "192.0.2.80",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 2, 0),
            "admin",
            "192.0.2.80",
            "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 0, 0),
            "admin",
            "192.0.2.80",
            "FAILED"
        )
    ]

    alerts = detect_success_after_failures(events)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 3
def test_brute_force_returns_correct_detection_window():
    events = [
        create_event(
            datetime(2026, 12, 19, 10, 0, 5),
            "admin", "192.0.2.10", "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 0, 15),
            "admin", "192.0.2.10", "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 0, 25),
            "admin", "192.0.2.10", "FAILED"
        ),
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["max_attempts"] == 3
    assert alerts[0]["window_start"] == "2026-12-19 10:00:05"
    assert alerts[0]["window_end"] == "2026-12-19 10:00:25"

def test_brute_force_keeps_first_window_when_attempt_counts_tie():
    events = [
        create_event(
            datetime(2026, 12, 19, 10, 0, 0),
            "admin", "192.0.2.20", "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 0, 10),
            "admin", "192.0.2.20", "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 2, 0),
            "admin", "192.0.2.20", "FAILED"
        ),
        create_event(
            datetime(2026, 12, 19, 10, 2, 10),
            "admin", "192.0.2.20", "FAILED"
        ),
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["max_attempts"] == 2
    assert alerts[0]["window_start"] == "2026-12-19 10:00:00"
    assert alerts[0]["window_end"] == "2026-12-19 10:00:10"
