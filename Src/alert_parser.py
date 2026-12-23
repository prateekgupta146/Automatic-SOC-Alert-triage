"""
Alert Parser Module
Automated SOC Alert Triage

Responsibilities:
- Load JSON and CSV alert datasets.
- Validate mandatory alert attributes.
- Normalize alert records.
- Identify invalid records.
- Prepare structured alerts for downstream processing.
"""

import csv
import json
from datetime import datetime, timezone
from pathlib import Path


REQUIRED_FIELDS = [
    "alert_id",
    "timestamp",
    "hostname",
    "username",
    "event_type",
    "description",
    "indicator",
    "confidence"
]


def normalize_alert(alert):
    """Normalize an individual alert record."""

    normalized = {}

    for key, value in alert.items():
        normalized[key] = (
            value.strip() if isinstance(value, str) else value
        )

    normalized["alert_id"] = str(normalized["alert_id"])
    normalized["confidence"] = int(normalized["confidence"])
    normalized["failed_attempts"] = int(
        normalized.get("failed_attempts") or 0
    )

    normalized["asset_criticality"] = str(
        normalized.get("asset_criticality", "low")
    ).lower()

    return normalized


def validate_alert(alert):
    """Validate an alert record."""

    if not isinstance(alert, dict):
        return False, "Alert must be a JSON object or dictionary."

    missing_fields = [
        field for field in REQUIRED_FIELDS
        if field not in alert or alert[field] in (None, "")
    ]

    if missing_fields:
        return False, f"Missing required fields: {missing_fields}"

    try:
        confidence = int(alert["confidence"])

        if not 0 <= confidence <= 100:
            return False, "Confidence must be between 0 and 100."

        failed_attempts = int(alert.get("failed_attempts") or 0)

        if failed_attempts < 0:
            return False, "Failed attempts cannot be negative."

        datetime.fromisoformat(
            str(alert["timestamp"]).replace("Z", "+00:00")
        )

    except (ValueError, TypeError, OverflowError):
        return False, "Invalid timestamp or numeric field."

    return True, "Valid alert."


def load_alerts(file_path):
    """
    Load and validate alerts from JSON or CSV.

    Returns:
        valid_alerts: List of normalized alert records.
        errors: List of invalid record descriptions.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Alert dataset not found: {path}"
        )

    extension = path.suffix.lower()

    if extension == ".json":
        with path.open("r", encoding="utf-8") as file:
            raw_alerts = json.load(file)

    elif extension == ".csv":
        with path.open(
            "r", encoding="utf-8-sig", newline=""
        ) as file:
            raw_alerts = list(csv.DictReader(file))

    else:
        raise ValueError(
            "Unsupported format. Use JSON or CSV."
        )

    if not isinstance(raw_alerts, list):
        raise ValueError(
            "Dataset must contain a list of alert records."
        )

    valid_alerts = []
    errors = []
    seen_ids = set()

    for index, alert in enumerate(raw_alerts, start=1):

        is_valid, message = validate_alert(alert)

        if not is_valid:
            errors.append(
                f"Record {index}: {message}"
            )
            continue

        try:
            normalized = normalize_alert(alert)

            if normalized["alert_id"] in seen_ids:
                errors.append(
                    f"Record {index}: Duplicate alert ID."
                )
                continue

            seen_ids.add(normalized["alert_id"])
            valid_alerts.append(normalized)

        except (ValueError, TypeError, KeyError) as error:
            errors.append(
                f"Record {index}: {str(error)}"
            )

    return valid_alerts, errors


if __name__ == "__main__":

    dataset = Path(__file__).resolve().parent.parent / "data" / "sample-alerts.json"

    alerts, errors = load_alerts(dataset)

    print("\n========== ALERT PARSER ==========")
    print(f"Valid alerts: {len(alerts)}")
    print(f"Invalid records: {len(errors)}")

    for error in errors:
        print(f"[ERROR] {error}")
