import pytest

from wazuh_integration.normalizer import normalize_wazuh_finding


def test_normalize_failed_sudo_authentication():
    finding = {
        "@timestamp": "2026-12-20T21:58:15.000+05:30",
        "event.action": "authentication-failure",
        "event.category": ["authentication"],
        "event.outcome": "failure",
        "event.doc_id": "document-001",
        "message": "pam_unix(sudo:auth): authentication failure",
        "process.name": "sudo",
        "process.pid": 7806,
        "user.name": "khushii_29",
        "wazuh.agent.name": "mini-soc-wsl-01",
        "wazuh.event.id": "event-001",
        "wazuh.rule.level": "low"
    }

    result = normalize_wazuh_finding(finding)

    assert result["source_event_id"] == "document-001"
    assert result["alert_type"] == "WAZUH_AUTH_FAILURE"
    assert result["severity"] == "LOW"
    assert result["source_ip"] is None
    assert result["username"] == "khushii_29"
    assert result["process"] == "sudo"
    assert result["agent"] == "mini-soc-wsl-01"


def test_normalize_nested_wazuh_fields():
    finding = {
        "@timestamp": "2026-12-20T21:58:15.000+05:30",
        "event": {
            "action": "authentication-failure",
            "category": ["authentication"],
            "outcome": "failure",
            "doc_id": "document-002"
        },
        "message": "Failed sudo authentication",
        "process": {"name": "sudo", "pid": 7806},
        "user": {"name": "khushii_29"},
        "wazuh": {
            "agent": {"name": "mini-soc-wsl-01"},
            "event": {"id": "event-002"},
            "rule": {"level": "low"}
        }
    }

    result = normalize_wazuh_finding(finding)

    assert result["source_event_id"] == "document-002"
    assert result["username"] == "khushii_29"
    assert result["severity"] == "LOW"


def test_normalizer_uses_wazuh_event_id_as_fallback():
    finding = {
        "@timestamp": "2026-12-20T21:58:15.000+05:30",
        "event.action": "authentication-failure",
        "event.category": ["authentication"],
        "event.outcome": "failure",
        "message": "Failed authentication",
        "user.name": "khushii_29",
        "wazuh.event.id": "event-003",
        "wazuh.rule.level": "low"
    }

    result = normalize_wazuh_finding(finding)

    assert result["source_event_id"] == "event-003"


def test_normalizer_rejects_missing_event_id():
    finding = {
        "@timestamp": "2026-12-20T21:58:15.000+05:30",
        "event.action": "authentication-failure",
        "event.category": ["authentication"],
        "event.outcome": "failure",
        "wazuh.rule.level": "low"
    }

    with pytest.raises(ValueError, match="event identifier"):
        normalize_wazuh_finding(finding)


def test_normalizer_rejects_missing_timestamp():
    finding = {
        "event.action": "authentication-failure",
        "event.category": ["authentication"],
        "event.outcome": "failure",
        "wazuh.event.id": "event-004",
        "wazuh.rule.level": "low"
    }

    with pytest.raises(ValueError, match="timestamp"):
        normalize_wazuh_finding(finding)
