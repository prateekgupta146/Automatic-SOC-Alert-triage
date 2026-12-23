"""
Main Application
Automated SOC Alert Triage

Execution pipeline:
1. Load alert datasets.
2. Validate incoming records.
3. Load classification and severity rules.
4. Perform automated alert triage.
5. Prioritize security alerts.
6. Generate investigation reports.
"""

import argparse
import logging
from pathlib import Path

from alert_parser import load_alerts
from alert_classifier import load_classification_rules
from severity_engine import load_severity_config
from triage_engine import triage_alerts
from report_generator import generate_reports


# Project directory configuration

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data"
RULES_DIR = BASE_DIR / "rules"
REPORTS_DIR = BASE_DIR / "reports"


# Logging configuration

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

logger = logging.getLogger("SOC-Triage")


def run_pipeline(dataset_path):
    """Execute the complete SOC alert triage pipeline."""

    logger.info("Starting Automated SOC Alert Triage")

    # Step 1: Load security alerts

    logger.info("Loading security alert dataset...")

    alerts, errors = load_alerts(dataset_path)

    logger.info("Valid alerts loaded: %s", len(alerts))

    if errors:
        logger.warning(
            "Invalid records identified: %s",
            len(errors)
        )

        for error in errors:
            logger.warning(error)

    if not alerts:
        logger.error("No valid alerts available for processing.")
        return None

    # Step 2: Load classification rules

    classification_path = (
        RULES_DIR / "classification-rules.json"
    )

    classification_rules = load_classification_rules(
        classification_path
    )

    logger.info("Classification rules loaded.")

    # Step 3: Load severity configuration

    severity_path = RULES_DIR / "severity-rules.json"

    severity_config = load_severity_config(
        severity_path
    )

    logger.info("Severity configuration loaded.")

    # Step 4: Perform automated triage

    logger.info("Processing security alerts...")

    processed_alerts = triage_alerts(
        alerts,
        classification_rules,
        severity_config
    )

    logger.info(
        "Alert triage completed: %s alerts processed.",
        len(processed_alerts)
    )

    # Step 5: Generate reports

    logger.info("Generating triage reports...")

    report_paths = generate_reports(
        processed_alerts,
        REPORTS_DIR
    )

    logger.info("Report generation completed.")

    # Step 6: Display processing summary

    print("\n" + "=" * 55)
    print("       AUTOMATED SOC ALERT TRIAGE")
    print("=" * 55)

    print(f"Total Alerts: {len(processed_alerts)}")

    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for alert in processed_alerts:
        severity = alert["severity"]
        severity_counts[severity] += 1

    print("\nSEVERITY DISTRIBUTION")

    for severity, count in severity_counts.items():
        print(f"{severity}: {count}")

    print("\nPRIORITIZED ALERT QUEUE")

    for alert in processed_alerts:

        print(
            f"\nAlert ID: {alert['alert_id']}"
        )

        print(
            f"Category: {alert['category']}"
        )

        print(
            f"Severity: {alert['severity']}"
        )

        print(
            f"Risk Score: {alert['risk_score']}"
        )

        print(
            f"Priority: {alert['priority']}"
        )

        print(
            f"Status: {alert['triage_status']}"
        )

    print("\nGENERATED REPORTS")

    for report_type, report_path in report_paths.items():
        print(f"{report_type}: {report_path}")

    print("\n" + "=" * 55)
    print("SOC ALERT TRIAGE COMPLETED")
    print("=" * 55)

    return processed_alerts


def main():
    """Application entry point."""

    parser = argparse.ArgumentParser(
        description="Automated SOC Alert Triage System"
    )

    parser.add_argument(
        "--input",
        type=str,
        default=str(DATA_DIR / "sample-alerts.json"),
        help="Path to JSON or CSV alert dataset."
    )

    args = parser.parse_args()

    dataset_path = Path(args.input)

    try:
        run_pipeline(dataset_path)

    except (FileNotFoundError, ValueError, OSError) as error:
        logger.error("Application error: %s", error)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
