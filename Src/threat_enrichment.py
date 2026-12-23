"""
Threat Enrichment Module
Automated SOC Alert Triage

Responsibilities:
- Extract available threat context.
- Examine suspicious indicators.
- Enrich alert metadata.
- Provide investigation context.
"""

from datetime import datetime, timezone


def enrich_alert(alert):
    """Enrich an alert using available local information."""

    enriched = alert.copy()

    indicator = str(
        enriched.get("indicator", "")
    ).lower()

    enrichment = {
        "indicator": indicator,
        "indicator_status": "Configured indicator",
        "hostname_context": enriched.get(
            "hostname", "Unknown"
        ),
        "username_context": enriched.get(
            "username", "Unknown"
        ),
        "process_context": enriched.get(
            "process_name", "Not available"
        ),
        "source_ip_context": enriched.get(
            "source_ip", "Not available"
        ),
        "destination_ip_context": enriched.get(
            "destination_ip", "Not available"
        ),
        "asset_criticality": enriched.get(
            "asset_criticality", "Unknown"
        ),
        "enrichment_source": "Local alert metadata",
        "external_reputation_checked": False,
        "enrichment_timestamp": datetime.now(
            timezone.utc
        ).isoformat()
    }

    if indicator in (
        "known_suspicious_ip",
        "suspicious_executable"
    ):
        enrichment["investigation_context"] = (
            "Alert contains a configured suspicious indicator. "
            "Validate supporting evidence before escalation."
        )

    elif indicator in (
        "repeated_failed_logins",
        "single_failed_login"
    ):
        enrichment["investigation_context"] = (
            "Review authentication history, account activity, "
            "and source IP context."
        )

    elif indicator in (
        "encoded_powershell",
        "account_discovery",
        "service_creation",
        "scheduled_task_creation"
    ):
        enrichment["investigation_context"] = (
            "Review endpoint telemetry, process execution, "
            "and related system activity."
        )

    elif indicator == "network_scanning":
        enrichment["investigation_context"] = (
            "Review connection history and determine whether "
            "the activity is expected."
        )

    else:
        enrichment["investigation_context"] = (
            "Additional context is required for investigation."
        )

    enriched["threat_enrichment"] = enrichment

    return enriched


def enrich_alerts(alerts):
    """Enrich a collection of security alerts."""

    return [
        enrich_alert(alert)
        for alert in alerts
    ]


if __name__ == "__main__":

    sample = {
        "alert_id": "SOC-TEST-003",
        "indicator": "known_suspicious_ip",
        "hostname": "WIN-WS08",
        "username": "user02",
        "process_name": "unknown.exe",
        "source_ip": "192.0.2.55",
        "destination_ip": "203.0.113.80",
        "asset_criticality": "medium"
    }

    result = enrich_alert(sample)

    print("\n========== THREAT ENRICHMENT ==========")
    print(result["threat_enrichment"])
