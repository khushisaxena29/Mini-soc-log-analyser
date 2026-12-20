from storage.database import save_alert
from wazuh_integration.normalizer import normalize_wazuh_finding


def ingest_wazuh_finding(finding, db_path="data/soc_alerts.db"):
    """
    Normalize a Wazuh finding and persist it in SQLite.

    Returns:
        int: New database alert ID.
        None: Finding was already stored.
    """

    normalized = normalize_wazuh_finding(finding)

    alert_id = save_alert(
        alert_type=normalized["alert_type"],
        severity=normalized["severity"],
        source_ip=normalized["source_ip"],
        username=normalized["username"],
        event_time=normalized["event_time"],
        description=normalized["description"],
        details_json=normalized["details_json"],
        source_event_id=normalized["source_event_id"],
        db_path=db_path
    )

    return alert_id

def ingest_wazuh_findings(findings, db_path="data/soc_alerts.db"):
    """
    Process multiple Wazuh findings.

    Returns a summary containing:
        total_received: Number of findings received.
        ingested: Number successfully saved.
        duplicates: Number skipped as duplicates.
        rejected: Number of invalid findings.
        errors: Details of rejected findings.
    """

    if isinstance(findings, (str, bytes, dict)):
        raise ValueError("Findings must be an iterable of dictionaries.")

    try:
        findings = list(findings)
    except TypeError:
        raise ValueError("Findings must be iterable.") from None

    result = {
        "total_received": len(findings),
        "ingested": 0,
        "duplicates": 0,
        "rejected": 0,
        "errors": []
    }

    for index, finding in enumerate(findings):

        try:
            alert_id = ingest_wazuh_finding(
                finding,
                db_path=db_path
            )

            if alert_id is None:
                result["duplicates"] += 1
            else:
                result["ingested"] += 1

        except ValueError as error:
            result["rejected"] += 1

            result["errors"].append({
                "index": index,
                "error": str(error)
            })

    return result
