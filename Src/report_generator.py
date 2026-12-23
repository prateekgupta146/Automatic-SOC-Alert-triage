"""
SOC Report Generator
Automated SOC Alert Triage

Responsibilities:
- Generate JSON triage reports.
- Generate Markdown investigation reports.
- Summarize severity distribution.
- Document investigation recommendations.
"""

import json
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter


def generate_summary(alerts):
    """Generate an overall alert processing summary."""

    severity_counts = Counter(
        alert.get("severity", "Unknown")
        for alert in alerts
    )

    category_counts = Counter(
        alert.get("category", "Unclassified")
        for alert in alerts
    )

    return {
        "total_alerts": len(alerts),
        "severity_distribution": dict(severity_counts),
        "category_distribution": dict(category_counts),
        "critical_alerts": severity_counts.get("Critical", 0),
        "high_alerts": severity_counts.get("High", 0),
        "medium_alerts": severity_counts.get("Medium", 0),
        "low_alerts": severity_counts.get("Low", 0)
    }


def generate_json_report(alerts, output_path):
    """Export processed alerts as a JSON report."""

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    report = {
        "project": "Automated SOC Alert Triage",
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "summary": generate_summary(alerts),
        "alerts": alerts
    }

    with output.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    return output


def generate_markdown_report(alerts, output_path):
    """Generate a Markdown investigation report."""

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    summary = generate_summary(alerts)

    lines = [
        "# Automated SOC Alert Triage Report",
        "",
        f"**Generated:** {datetime.now(timezone.utc).isoformat()}",
        "",
        "## 1. Executive Summary",
        "",
        f"- Total alerts processed: {summary['total_alerts']}",
        f"- Critical alerts: {summary['critical_alerts']}",
        f"- High alerts: {summary['high_alerts']}",
        f"- Medium alerts: {summary['medium_alerts']}",
        f"- Low alerts: {summary['low_alerts']}",
        "",
        "## 2. Severity Distribution",
        "",
        "| Severity | Count |",
        "|---|---:|"
    ]

    for severity in ["Critical", "High", "Medium", "Low"]:
        count = summary["severity_distribution"].get(
            severity, 0
        )

        lines.append(f"| {severity} | {count} |")

    lines.extend([
        "",
        "## 3. Alert Classification",
        "",
        "| Alert ID | Category | Severity | Risk Score | Priority |",
        "|---|---|---|---:|---:|"
    ])

    for alert in alerts:
        lines.append(
            f"| {alert.get('alert_id', 'N/A')} "
            f"| {alert.get('category', 'N/A')} "
            f"| {alert.get('severity', 'N/A')} "
            f"| {alert.get('risk_score', 0)} "
            f"| {alert.get('priority', 'N/A')} |"
        )

    lines.extend([
        "",
        "## 4. Investigation Details",
        ""
    ])

    for alert in alerts:

        mitre = alert.get("mitre_mapping", {})

        lines.extend([
            f"### {alert.get('alert_id', 'Unknown Alert')}",
            "",
            f"- **Hostname:** {alert.get('hostname', 'N/A')}",
            f"- **Username:** {alert.get('username', 'N/A')}",
            f"- **Category:** {alert.get('category', 'N/A')}",
            f"- **Severity:** {alert.get('severity', 'N/A')}",
            f"- **Risk Score:** {alert.get('risk_score', 0)}",
            f"- **Triage Status:** {alert.get('triage_status', 'N/A')}",
            f"- **Description:** {alert.get('description', 'N/A')}",
            f"- **MITRE Technique:** {mitre.get('technique_id') or 'Not mapped'}",
            f"- **MITRE Technique Name:** {mitre.get('technique_name') or 'Not mapped'}",
            "",
            "**Recommended Investigation Actions:**",
            ""
        ])

        for action in alert.get("recommended_actions", []):
            lines.append(f"- {action}")

        lines.extend([
            "",
            "**Analyst Review:** Required",
            "",
            "**Incident Confirmation:** Not established by automated triage.",
            "",
            "---",
            ""
        ])

    lines.extend([
        "## 5. Analyst Review",
        "",
        "All automated classifications and severity assessments require "
        "human validation.",
        "",
        "## 6. Conclusion",
        "",
        "The report summarizes the automated processing and prioritization "
        "of the supplied security alert dataset.",
        "",
        "The generated output is intended to support SOC investigation "
        "rather than replace analyst decision-making."
    ])

    output.write_text(
        "\n".join(lines),
        encoding="utf-8"
    )

    return output


def generate_reports(alerts, output_directory):
    """Generate both JSON and Markdown reports."""

    output_directory = Path(output_directory)

    json_path = output_directory / "triage-report.json"
    markdown_path = output_directory / "triage-report.md"

    generate_json_report(alerts, json_path)
    generate_markdown_report(alerts, markdown_path)

    return {
        "json_report": str(json_path),
        "markdown_report": str(markdown_path)
    }


if __name__ == "__main__":

    sample_alerts = []

    results = generate_reports(
        sample_alerts,
        Path(__file__).resolve().parent.parent / "reports"
    )

    print("\n========== REPORT GENERATION ==========")

    for report_type, report_path in results.items():
        print(f"{report_type}: {report_path}")
