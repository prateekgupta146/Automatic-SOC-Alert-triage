"""
Alert Classification Module
Automated SOC Alert Triage

Responsibilities:
- Classify security alerts.
- Match alert indicators against configured rules.
- Assign threat categories.
- Record classification explanations.
"""

import json
from pathlib import Path


DEFAULT_RULES = {
    "default_category": "Unclassified",
    "rules": [
        {
            "indicator": "repeated_failed_logins",
            "category": "Suspicious Authentication",
            "description": "Multiple failed authentication attempts."
        },
        {
            "indicator": "encoded_powershell",
            "category": "Suspicious Process Execution",
            "description": "PowerShell executed with encoded arguments."
        },
        {
            "indicator": "known_suspicious_ip",
            "category": "Network Threat",
            "description": "Connection matched a configured suspicious IP indicator."
        },
        {
            "indicator": "suspicious_executable",
            "category": "Malware-Related Activity",
            "description": "Unexpected executable activity detected."
        },
        {
            "indicator": "account_discovery",
            "category": "Reconnaissance Activity",
            "description": "Account discovery behavior observed."
        },
        {
            "indicator": "service_creation",
            "category": "Privilege Escalation Indicators",
            "description": "Unexpected Windows service creation."
        },
        {
            "indicator": "network_scanning",
            "category": "Reconnaissance Activity",
            "description": "Repeated network connection attempts."
        },
        {
            "indicator": "single_failed_login",
            "category": "Authentication Activity",
            "description": "An isolated failed authentication attempt."
        },
        {
            "indicator": "scheduled_task_creation",
            "category": "Persistence Indicators",
            "description": "Unexpected scheduled task creation."
        },
        {
            "indicator": "routine_system_query",
            "category": "Informational Activity",
            "description": "Routine system information query."
        }
    ]
}


def load_classification_rules(rules_path=None):
    """Load classification rules from a JSON configuration."""

    if rules_path is None:
        return DEFAULT_RULES

    path = Path(rules_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Classification rules not found: {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        config = json.load(file)

    if not isinstance(config, dict) or not isinstance(
        config.get("rules"), list
    ):
        raise ValueError("Invalid classification rules configuration.")

    return config


def classify_alert(alert, rules=None):
    """Assign a category to an individual alert."""

    if rules is None:
        rules = DEFAULT_RULES

    indicator = str(alert.get("indicator", "")).lower()

    for rule in rules.get("rules", []):

        if indicator == str(rule.get("indicator", "")).lower():

            alert["category"] = rule["category"]
            alert["classification_reason"] = rule.get(
                "description",
                "Matched a configured classification rule."
            )

            return alert

    alert["category"] = rules.get(
        "default_category", "Unclassified"
    )

    alert["classification_reason"] = (
        "No matching classification rule was found."
    )

    return alert


def classify_alerts(alerts, rules=None):
    """Classify a collection of security alerts."""

    return [
        classify_alert(alert.copy(), rules)
        for alert in alerts
    ]


if __name__ == "__main__":

    sample_alert = {
        "alert_id": "SOC-TEST-001",
        "indicator": "encoded_powershell"
    }

    result = classify_alert(sample_alert)

    print("\n========== ALERT CLASSIFICATION ==========")
    print(json.dumps(result, indent=4))
