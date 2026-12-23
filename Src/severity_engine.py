"""
Severity Assessment Engine
Automated SOC Alert Triage

Responsibilities:
- Evaluate alert risk.
- Calculate severity scores.
- Assign severity levels.
- Provide transparent scoring explanations.
"""

import json
from pathlib import Path


DEFAULT_CONFIG = {
    "thresholds": {
        "critical": 85,
        "high": 70,
        "medium": 45
    },
    "asset_weights": {
        "critical": 20,
        "high": 15,
        "medium": 10,
        "low": 0
    },
    "indicator_weights": {
        "repeated_failed_logins": 15,
        "encoded_powershell": 15,
        "known_suspicious_ip": 15,
        "suspicious_executable": 15,
        "account_discovery": 8,
        "service_creation": 15,
        "network_scanning": 10,
        "single_failed_login": 0,
        "scheduled_task_creation": 12,
        "routine_system_query": 0
    }
}


def load_severity_config(config_path=None):
    """Load severity configuration."""

    if config_path is None:
        return DEFAULT_CONFIG

    path = Path(config_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Severity configuration not found: {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        config = json.load(file)

    required = [
        "thresholds",
        "asset_weights",
        "indicator_weights"
    ]

    for key in required:
        if key not in config:
            raise ValueError(
                f"Missing severity configuration: {key}"
            )

    return config


def calculate_risk_score(alert, config=None):
    """
    Calculate an illustrative risk score.

    Maximum score is capped at 100.
    """

    if config is None:
        config = DEFAULT_CONFIG

    confidence = int(alert.get("confidence", 0))
    asset = str(
        alert.get("asset_criticality", "low")
    ).lower()

    indicator = str(
        alert.get("indicator", "")
    ).lower()

    asset_weight = config["asset_weights"].get(asset, 0)

    indicator_weight = config[
        "indicator_weights"
    ].get(indicator, 0)

    failed_attempts = int(
        alert.get("failed_attempts", 0)
    )

    authentication_weight = (
        10 if failed_attempts >= 10 else
        5 if failed_attempts >= 5 else
        0
    )

    confidence_score = confidence * 0.6

    raw_score = (
        confidence_score
        + asset_weight
        + indicator_weight
        + authentication_weight
    )

    risk_score = round(min(raw_score, 100), 2)

    reasons = [
        f"Detection confidence contribution: {confidence_score:.2f}",
        f"Asset criticality contribution: {asset_weight}",
        f"Indicator risk contribution: {indicator_weight}",
        f"Authentication activity contribution: {authentication_weight}"
    ]

    return risk_score, reasons


def assign_severity(risk_score, config=None):
    """Assign a severity level using configured thresholds."""

    if config is None:
        config = DEFAULT_CONFIG

    thresholds = config["thresholds"]

    if risk_score >= thresholds["critical"]:
        return "Critical"

    if risk_score >= thresholds["high"]:
        return "High"

    if risk_score >= thresholds["medium"]:
        return "Medium"

    return "Low"


def assess_severity(alert, config=None):
    """Calculate risk score and assign severity to an alert."""

    risk_score, reasons = calculate_risk_score(
        alert, config
    )

    alert["risk_score"] = risk_score
    alert["severity"] = assign_severity(
        risk_score, config
    )
    alert["severity_reasons"] = reasons

    return alert


def assess_alerts(alerts, config=None):
    """Assess severity for multiple alerts."""

    return [
        assess_severity(alert.copy(), config)
        for alert in alerts
    ]


if __name__ == "__main__":

    test_alert = {
        "alert_id": "SOC-TEST-002",
        "confidence": 95,
        "asset_criticality": "critical",
        "indicator": "repeated_failed_logins",
        "failed_attempts": 18
    }

    result = assess_severity(test_alert)

    print("\n========== SEVERITY ASSESSMENT ==========")
    print(json.dumps(result, indent=4))
