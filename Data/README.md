# Sample Security Alert Dataset

## 1. Overview

This directory contains sample security alert datasets used by the Automated SOC Alert Triage project.

The datasets provide structured security event records for testing alert ingestion, parsing, classification, severity assessment, threat mapping, and automated triage.

## 2. Dataset Files

| File | Description |
|---|---|
| sample-alerts.json | Security alerts stored in JSON format |
| sample-alerts.csv | Equivalent security alerts stored in CSV format |

Both datasets contain the same ten sample security alerts.

## 3. Dataset Attributes

| Attribute | Description |
|---|---|
| alert_id | Unique security alert identifier |
| timestamp | Date and time of the event |
| hostname | Name of the affected host |
| username | Associated user account |
| source_ip | Source IP address |
| destination_ip | Destination IP address |
| event_type | Type of security event |
| description | Description of observed activity |
| process_name | Associated process name |
| command_line | Available command-line information |
| failed_attempts | Number of failed authentication attempts |
| asset_criticality | Criticality of the affected asset |
| indicator | Configured detection indicator |
| confidence | Illustrative detection confidence score |

## 4. Included Security Scenarios

The dataset includes examples of:

- Repeated failed authentication attempts.
- Encoded PowerShell execution.
- Suspicious network connections.
- Unexpected executable activity.
- Account discovery.
- Windows service creation.
- Network scanning.
- Isolated failed authentication.
- Scheduled task creation.
- Routine system information queries.

## 5. Dataset Usage

These datasets are intended for:

- Alert parser testing.
- Classification rule validation.
- Severity engine testing.
- Alert prioritization.
- MITRE ATT&CK mapping.
- Investigation report generation.

The JSON and CSV files are alternative representations of the same dataset.

## 6. Data Quality and Limitations

The dataset is synthetic and intended for educational and testing purposes.

The IP addresses use documentation-only ranges and must not be treated as real threat intelligence indicators.

Process names, descriptions, confidence values, and security scenarios are illustrative.

The confidence field represents a sample detection score, not a statistically validated probability of malicious activity.

## 7. Important Note

The presence of a suspicious indicator does not independently confirm a security incident.

Final investigation outcomes require supporting evidence and SOC analyst validation.
