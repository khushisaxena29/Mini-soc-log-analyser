import json

import pytest

from storage.database import initialize_database, get_alerts
from wazuh_integration.ingest import ingest_wazuh_finding


@pytest.fixture
def test_db(tmp_path):
    db_path = tmp_path / "wazuh_test.db"
    initialize_database(db_path)
    return db_path


@pytest.fixture
def sample_finding():
    return {
        "@timestamp": "2026-12-20T21:58:15.000+05:30",
        "event.action": "authentication-failure",
        "event.category": ["authentication"],
        "event.outcome": "failure",
        "event.doc_id": "wazuh-document-001",
        "message": "Failed sudo authentication",
        "process.name": "sudo",
        "process.pid": 7806,
        "user.name": "khushii_29",
        "wazuh.agent.name": "mini-soc-wsl-01",
        "wazuh.rule.level": "low"
    }


def test_ingest_wazuh_finding(test_db, sample_finding):
    alert_id = ingest_wazuh_finding(
        sample_finding,
        db_path=test_db
    )

    assert alert_id is not None

    alerts = get_alerts(db_path=test_db)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "WAZUH_AUTH_FAILURE"
    assert alerts[0]["severity"] == "LOW"
    assert alerts[0]["source_ip"] is None
    assert alerts[0]["username"] == "khushii_29"
    assert alerts[0]["source_event_id"] == "wazuh-document-001"


def test_ingest_duplicate_wazuh_finding(test_db, sample_finding):
    first_id = ingest_wazuh_finding(
        sample_finding,
        db_path=test_db
    )

    second_id = ingest_wazuh_finding(
        sample_finding,
        db_path=test_db
    )

    assert first_id is not None
    assert second_id is None
    assert len(get_alerts(db_path=test_db)) == 1


def test_ingest_preserves_original_finding(test_db, sample_finding):
    ingest_wazuh_finding(
        sample_finding,
        db_path=test_db
    )

    alerts = get_alerts(db_path=test_db)
    details = json.loads(alerts[0]["details_json"])

    assert details["event.doc_id"] == "wazuh-document-001"
    assert details["wazuh.agent.name"] == "mini-soc-wsl-01"

def test_ingest_multiple_wazuh_findings(test_db, sample_finding):
    from wazuh_integration.ingest import ingest_wazuh_findings

    second_finding = sample_finding.copy()
    second_finding["event.doc_id"] = "wazuh-document-002"
    second_finding["wazuh.event.id"] = "event-002"

    result = ingest_wazuh_findings(
        [sample_finding, second_finding],
        db_path=test_db
    )

    assert result["total_received"] == 2
    assert result["ingested"] == 2
    assert result["duplicates"] == 0
    assert result["rejected"] == 0
    assert len(get_alerts(db_path=test_db)) == 2


def test_batch_ingestion_skips_duplicates(test_db, sample_finding):
    from wazuh_integration.ingest import ingest_wazuh_findings

    result = ingest_wazuh_findings(
        [sample_finding, sample_finding],
        db_path=test_db
    )

    assert result["total_received"] == 2
    assert result["ingested"] == 1
    assert result["duplicates"] == 1
    assert result["rejected"] == 0


def test_batch_ingestion_continues_after_invalid_finding(
    test_db, sample_finding
):
    from wazuh_integration.ingest import ingest_wazuh_findings

    invalid_finding = {
        "event.action": "authentication-failure",
        "event.outcome": "failure"
    }

    result = ingest_wazuh_findings(
        [invalid_finding, sample_finding],
        db_path=test_db
    )

    assert result["total_received"] == 2
    assert result["ingested"] == 1
    assert result["rejected"] == 1
    assert len(result["errors"]) == 1
    assert len(get_alerts(db_path=test_db)) == 1


def test_batch_ingestion_handles_empty_list(test_db):
    from wazuh_integration.ingest import ingest_wazuh_findings

    result = ingest_wazuh_findings([], db_path=test_db)

    assert result["total_received"] == 0
    assert result["ingested"] == 0
    assert result["duplicates"] == 0
    assert result["rejected"] == 0
