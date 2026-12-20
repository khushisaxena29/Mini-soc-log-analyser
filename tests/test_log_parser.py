import pytest

from detection_engine.log_parser import parse_logs


def test_parse_valid_log(tmp_path):
    log_file = tmp_path / "valid.log"

    log_file.write_text(
        "2026-12-19 09:10:22 USER=admin "
        "IP=192.168.1.10 STATUS=SUCCESS\n",
        encoding="utf-8"
    )

    events, errors = parse_logs(log_file)

    assert len(events) == 1
    assert len(errors) == 0
    assert events[0]["user"] == "admin"
    assert events[0]["ip"] == "192.168.1.10"
    assert events[0]["status"] == "SUCCESS"


def test_skip_empty_lines(tmp_path):
    log_file = tmp_path / "empty_lines.log"

    log_file.write_text(
        "\n"
        "2026-12-19 09:10:22 USER=admin "
        "IP=192.168.1.10 STATUS=SUCCESS\n"
        "\n",
        encoding="utf-8"
    )

    events, errors = parse_logs(log_file)

    assert len(events) == 1
    assert len(errors) == 0


def test_invalid_status_is_rejected(tmp_path):
    log_file = tmp_path / "invalid_status.log"

    log_file.write_text(
        "2026-12-19 09:10:22 USER=admin "
        "IP=192.168.1.10 STATUS=UNKNOWN\n",
        encoding="utf-8"
    )

    events, errors = parse_logs(log_file)

    assert len(events) == 0
    assert len(errors) == 1
    assert "Invalid login status" in errors[0]


def test_missing_username_is_rejected(tmp_path):
    log_file = tmp_path / "missing_user.log"

    log_file.write_text(
        "2026-12-19 09:10:22 USER= IP=192.168.1.10 STATUS=SUCCESS\n",
        encoding="utf-8"
    )

    events, errors = parse_logs(log_file)

    assert len(events) == 0
    assert len(errors) == 1
    assert "Missing username or IP" in errors[0]
def test_invalid_timestamp_is_rejected(tmp_path):
    log_file = tmp_path / "invalid_timestamp.log"

    log_file.write_text(
        "INVALID_DATE 09:10:22 USER=admin "
        "IP=192.168.1.10 STATUS=SUCCESS\n",
        encoding="utf-8"
    )

    events, errors = parse_logs(log_file)

    assert len(events) == 0
    assert len(errors) == 1


def test_empty_log_file(tmp_path):
    log_file = tmp_path / "empty.log"
    log_file.write_text("", encoding="utf-8")

    events, errors = parse_logs(log_file)

    assert len(events) == 0
    assert len(errors) == 0
