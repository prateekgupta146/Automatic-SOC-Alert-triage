def triage_alert(
    alert,
    classification_rules=None,
    severity_config=None
):
    """Perform complete triage on an individual alert."""

    result = alert.copy()

    result = classify_alert(result, classification_rules)
    result = assess_severity(result, severity_config)
    result = enrich_alert(result)
    result = map_mitre_technique(result)

    result["triage_status"] = determine_triage_status(
        result["severity"],
        result["category"]
    )

    result["priority"] = PRIORITY_MAPPING.get(
        result["severity"], 4
    )

    result["recommended_actions"] = generate_recommendations(
        result
    )

    result["analyst_review_required"] = True
    result["incident_confirmed"] = False

    return result


def triage_alerts(
    alerts,
    classification_rules=None,
    severity_config=None
):
    """Process and prioritize multiple security alerts."""

    processed_alerts = [
        triage_alert(
            alert,
            classification_rules,
            severity_config
        )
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
