"""
SOC Alert Triage Engine
Automated SOC Alert Triage

Responsibilities:
- Integrate alert processing modules.
- Perform automated triage.
- Determine investigation priority.
- Generate structured triage decisions.
- Sort alerts by risk score.
"""

from alert_classifier import classify_alert
from severity_engine import assess_severity
from threat_enrichment import enrich_alert
from mitre_mapper import map_mitre_technique


PRIORITY_MAPPING = {
    "Critical": 1,
    "High": 2,
    "Medium": 3,
    "Low": 4
}


def determine_triage_status(severity, category):
    """Determine the recommended triage handling status."""

    if severity in ("Critical", "High"):
        return "Priority Investigation Required"

    if severity == "Medium":
        return "Analyst Review Required"

    if category == "Informational Activity":
        return "Routine Review"

    return "Standard Monitoring"


def generate_recommendations(alert):
    """Generate investigation recommendations."""

    category = alert.get("category", "")

    recommendations = {
        "Suspicious Authentication": [
            "Review authentication logs.",
            "Check for repeated failed login patterns.",
            "Validate source IP and account activity."
        ],

        "Suspicious Process Execution": [
            "Review process execution telemetry.",
            "Examine command-line arguments.",
            "Investigate parent-child process relationships."
        ],

        "Network Threat": [
            "Review network connection history.",
            "Validate the destination indicator.",
            "Correlate related endpoint events."
        ],

        "Malware-Related Activity": [
            "Examine the suspicious executable.",
            "Review associated file and process events.",
            "Check available endpoint security detections."
        ],

        "Reconnaissance Activity": [
            "Review account discovery or scanning activity.",
            "Examine related host and network events.",
            "Determine whether the activity was authorized."
        ],

        "Privilege Escalation Indicators": [
            "Review service creation activity.",
            "Validate account privileges.",
            "Correlate related system events."
        ],

        "Persistence Indicators": [
            "Review scheduled task configuration.",
            "Inspect task creation history.",
            "Correlate related process execution events."
        ],

        "Authentication Activity": [
            "Review the authentication event.",
            "Determine whether additional failed attempts occurred.",
            "Monitor for repeated activity."
        ],

        "Informational Activity": [
            "Review the event for operational relevance.",
            "Retain the event according to monitoring policy."
        ]
    }

    return recommendations.get(
        category,
        [
            "Review the alert manually.",
            "Collect additional supporting evidence.",
            "Determine the appropriate investigation priority."
        ]
    )


def triage_alert(alert):
    """Perform the complete triage process on one alert."""

    result = alert.copy()

    # Step 1: Classification
    result = classify_alert(result)

    # Step 2: Severity assessment
    result = assess_severity(result)

    # Step 3: Threat enrichment
    result = enrich_alert(result)

    # Step 4: MITRE ATT&CK mapping
    result = map_mitre_technique(result)

    # Step 5: Triage status
    result["triage_status"] = determine_triage_status(
        result["severity"],
        result["category"]
    )

    # Step 6: Priority
    result["priority"] = PRIORITY_MAPPING.get(
        result["severity"], 4
    )

    # Step 7: Investigation recommendations
    result["recommended_actions"] = (
        generate_recommendations(result)
    )

    # Step 8: Analyst validation
    result["analyst_review_required"] = True
    result["incident_confirmed"] = False

    return result


def triage_alerts(alerts):
    """Process and prioritize multiple security alerts."""

    processed_alerts = [
        triage_alert(alert)
        for alert in alerts
    ]

    processed_alerts.sort(
        key=lambda alert: (
            alert["priority"],
            -alert["risk_score"],
            alert["timestamp"]
        )
    )

    return processed_alerts


if __name__ == "__main__":

    sample_alert = {
        "alert_id": "SOC-TEST-005",
        "timestamp": "2026-12-20T09:15:00Z",
        "hostname": "WIN-DC01",
        "username": "administrator",
        "source_ip": "203.0.113.25",
        "destination_ip": "192.0.2.10",
        "event_type": "authentication",
        "description": "Multiple failed login attempts",
        "process_name": "winlogon.exe",
        "command_line": "",
        "failed_attempts": 18,
        "asset_criticality": "critical",
        "indicator": "repeated_failed_logins",
        "confidence": 95
    }

    result = triage_alert(sample_alert)

    print("\n========== SOC TRIAGE RESULT ==========")
    print(f"Alert ID: {result['alert_id']}")
    print(f"Category: {result['category']}")
    print(f"Severity: {result['severity']}")
    print(f"Risk Score: {result['risk_score']}")
    print(f"Priority: {result['priority']}")
    print(f"Status: {result['triage_status']}")
    print(f"MITRE: {result['mitre_mapping']}")
