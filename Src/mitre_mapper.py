"""
MITRE ATT&CK Mapping Module
Automated SOC Alert Triage

Responsibilities:
- Map suspicious indicators to ATT&CK techniques.
- Identify associated tactics.
- Provide technique references.
- Preserve unmapped alerts for analyst review.
"""

MITRE_MAPPINGS = {
    "repeated_failed_logins": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "reference": "https://attack.mitre.org/techniques/T1110/"
    },

    "single_failed_login": {
        "technique_id": None,
        "technique_name": None,
        "tactic": None,
        "reference": None
    },

    "encoded_powershell": {
        "technique_id": "T1059.001",
        "technique_name": "PowerShell",
        "tactic": "Execution",
        "reference": "https://attack.mitre.org/techniques/T1059/001/"
    },

    "account_discovery": {
        "technique_id": "T1087",
        "technique_name": "Account Discovery",
        "tactic": "Discovery",
        "reference": "https://attack.mitre.org/techniques/T1087/"
    },

    "service_creation": {
        "technique_id": "T1569.002",
        "technique_name": "Service Execution",
        "tactic": "Execution",
        "reference": "https://attack.mitre.org/techniques/T1569/002/"
    },

    "network_scanning": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "reference": "https://attack.mitre.org/techniques/T1046/"
    },

    "scheduled_task_creation": {
        "technique_id": "T1053",
        "technique_name": "Scheduled Task/Job",
        "tactic": "Execution",
        "reference": "https://attack.mitre.org/techniques/T1053/"
    },

    "known_suspicious_ip": {
        "technique_id": None,
        "technique_name": None,
        "tactic": None,
        "reference": None
    },

    "suspicious_executable": {
        "technique_id": None,
        "technique_name": None,
        "tactic": None,
        "reference": None
    },

    "routine_system_query": {
        "technique_id": None,
        "technique_name": None,
        "tactic": None,
        "reference": None
    }
}


def map_mitre_technique(alert):
    """Map an alert indicator to an ATT&CK technique."""

    indicator = str(
        alert.get("indicator", "")
    ).lower()

    mapping = MITRE_MAPPINGS.get(indicator)

    if mapping is None or mapping["technique_id"] is None:

        alert["mitre_mapping"] = {
            "mapped": False,
            "technique_id": None,
            "technique_name": None,
            "tactic": None,
            "reference": None,
            "mapping_status": "Requires analyst validation"
        }

        return alert

    alert["mitre_mapping"] = {
        "mapped": True,
        "technique_id": mapping["technique_id"],
        "technique_name": mapping["technique_name"],
        "tactic": mapping["tactic"],
        "reference": mapping["reference"],
        "mapping_status": "Illustrative indicator-based mapping"
    }

    return alert


def map_alerts(alerts):
    """Map ATT&CK techniques for multiple alerts."""

    return [
        map_mitre_technique(alert.copy())
        for alert in alerts
    ]


if __name__ == "__main__":

    test_alert = {
        "alert_id": "SOC-TEST-004",
        "indicator": "encoded_powershell"
    }

    result = map_mitre_technique(test_alert)

    print("\n========== MITRE ATT&CK MAPPING ==========")
    print(result["mitre_mapping"])
