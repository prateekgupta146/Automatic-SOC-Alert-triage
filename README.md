# Automated SOC Alert Triage

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Project](https://img.shields.io/badge/Project-SOC%20Automation-red)
![Security](https://img.shields.io/badge/Focus-Blue%20Team-darkblue)
![Status](https://img.shields.io/badge/Status-Portfolio%20Project-success)
![License](https://img.shields.io/badge/License-MIT-green)

## 1. Project Overview

**Automated SOC Alert Triage** is a Python-based cybersecurity project designed to streamline the initial analysis and prioritization of security alerts within a Security Operations Center (SOC).

Security teams frequently receive large volumes of alerts from endpoint monitoring systems, authentication logs, network security tools, and other security platforms. Manually reviewing every alert can consume valuable analyst time and make it difficult to identify high-priority security events.

This project implements a rule-based alert triage workflow that processes structured security alerts, classifies suspicious activities, calculates risk scores, assigns severity levels, enriches alert metadata, maps applicable activities to the MITRE ATT&CK framework, and generates investigation reports.

The solution demonstrates how repetitive first-level SOC triage tasks can be organized and partially automated using Python.

**Important:** This is a local, rule-based portfolio implementation that processes supplied alert records. It is not a live SIEM integration or a production-grade automated detection platform.

## 2. Project Objectives

- Automate the initial processing of structured security alerts.
- Classify suspicious activities using predefined indicators and rules.
- Calculate risk scores based on confidence, asset criticality, and event characteristics.
- Assign severity levels to support alert prioritization.
- Enrich alerts with locally defined contextual metadata.
- Map applicable security activities to MITRE ATT&CK techniques.
- Generate structured JSON and Markdown triage reports.
- Support human analysts with investigation recommendations.
- Demonstrate practical Python programming and Blue Team security operations concepts.

## 3. Key Features

| Feature | Description |
|---|---|
| Alert Parsing | Reads and validates structured JSON and CSV alert records. |
| Alert Classification | Categorizes alerts according to predefined security indicators. |
| Risk Scoring | Calculates risk scores using confidence, asset criticality, and indicator weights. |
| Severity Assignment | Assigns Critical, High, Medium, or Low severity. |
| Alert Prioritization | Ranks alerts to help analysts focus on higher-risk events. |
| Threat Enrichment | Adds locally defined contextual metadata to processed alerts. |
| MITRE ATT&CK Mapping | Associates supported indicators with relevant ATT&CK techniques. |
| Report Generation | Produces structured JSON and Markdown triage reports. |
| Analyst Review | Retains human validation as part of the investigation workflow. |

## 4. Project Architecture

The project follows a modular Python architecture in which each component performs a specific stage of the alert triage process.

```text
Incoming Security Alerts
          |
          v
    Alert Parser
          |
          v
  Alert Classification
          |
          v
    Risk Assessment
          |
          v
   Threat Enrichment
          |
          v
   MITRE ATT&CK Mapping
          |
          v
  Alert Prioritization
          |
          v
   Report Generation
          |
          v
 JSON and Markdown Reports
          |
          v
     SOC Analyst
   Review and Validation
```

### Processing Workflow

1. **Alert Input:** Structured security alerts are loaded from JSON or CSV files.
2. **Validation:** Mandatory fields are checked and duplicate alert identifiers are rejected.
3. **Classification:** Security indicators are mapped to predefined activity categories.
4. **Risk Assessment:** A risk score is calculated using configured confidence, asset, and indicator weights, together with authentication-related scoring.
5. **Threat Enrichment:** Locally defined metadata is added to provide additional context.
6. **MITRE Mapping:** Supported indicators are mapped to relevant MITRE ATT&CK techniques and tactics.
7. **Prioritization:** Alerts are ranked according to severity and risk score.
8. **Reporting:** The system generates JSON and Markdown reports for analyst review.

## 5. Severity Classification

The project uses a risk-based severity model to categorize processed alerts.

| Risk Score | Severity | Priority |
|---|---|---|
| 85–100 | Critical | 1 |
| 70–84.99 | High | 2 |
| 45–69.99 | Medium | 3 |
| Below 45 | Low | 4 |

The scoring model considers:

- Alert confidence.
- Asset criticality.
- Security indicator risk weights.
- Failed authentication attempt thresholds.

Higher-priority alerts are placed ahead of lower-priority alerts for initial analyst attention.

These scores are rule-based triage indicators, not definitive measurements of compromise.

## 6. Supported Security Activities

The current project includes predefined indicators for the following security activities:

| Indicator | Classification |
|---|---|
| Repeated Failed Logins | Suspicious Authentication |
| Encoded PowerShell | Suspicious Process Execution |
| Known Suspicious IP | Network Threat |
| Suspicious Executable | Malware-Related Activity |
| Account Discovery | Reconnaissance Activity |
| Service Creation | Privilege Escalation Indicators |
| Network Scanning | Reconnaissance Activity |
| Single Failed Login | Authentication Activity |
| Scheduled Task Creation | Persistence Indicators |
| Routine System Query | Informational Activity |

These are predefined alert scenarios used to demonstrate classification and triage. They do not represent independently detected live attacks.

## 7. MITRE ATT&CK Mapping

The project incorporates the MITRE ATT&CK framework to provide additional context for selected security activities.

| Security Activity | Technique ID | Technique Name | Tactic |
|---|---|---|---|
| Repeated Failed Logins | T1110 | Brute Force | Credential Access |
| Encoded PowerShell | T1059.001 | PowerShell | Execution |
| Account Discovery | T1087 | Account Discovery | Discovery |
| Service Creation | T1569.002 | Service Execution | Execution |
| Network Scanning | T1046 | Network Service Discovery | Discovery |
| Scheduled Task Creation | T1053 | Scheduled Task/Job | Execution |

Indicators without an implemented mapping are retained for analyst validation rather than being assigned an unsupported technique.

Framework reference: [MITRE ATT&CK](https://attack.mitre.org/)

## 8. Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.10+ | Core development language |
| JSON | Structured alert input and report output |
| CSV | Alternative alert input format |
| Python Standard Library | File processing, validation, and report generation |
| Regular Python Modules | Modular classification, scoring, mapping, and triage |
| MITRE ATT&CK | Adversary behavior classification reference |
| Visual Studio Code | Development environment |
| GitHub | Project documentation and portfolio hosting |

The current implementation uses Python standard-library functionality and does not require third-party packages.

## 9. Repository Structure

```text
Automated-SOC-Alert-Triage/
│
├── data/
│   ├── sample-alerts.json
│   ├── sample-alerts.csv
│   └── README.md
│
├── docs/
│   └── Project documentation
│
├── reports/
│   ├── README.md
│   ├── sample-triage-report.md
│   ├── investigation-summary.md
│   └── Generated reports
│
├── rules/
│   ├── detection-rules.json
│   ├── severity-rules.json
│   └── classification-rules.json
│
├── screenshots/
│   ├── system-overview/
│   ├── alert-processing/
│   ├── severity-classification/
│   ├── mitre-mapping/
│   └── generated-reports/
│
├── src/
│   ├── main.py
│   ├── alert_parser.py
│   ├── alert_classifier.py
│   ├── severity_engine.py
│   ├── threat_enrichment.py
│   ├── mitre_mapper.py
│   ├── triage_engine.py
│   └── report_generator.py
│
├── tests/
│   ├── test_alert_parser.py
│   ├── test_classifier.py
│   ├── test_severity_engine.py
│   └── test_triage_engine.py
│
├── .gitignore
├── requirements.txt
├── LICENSE
└── README.md
```

## 10. Installation and Setup

### Prerequisites

- Python 3.10 or later.
- Visual Studio Code or another Python-compatible editor.
- GitHub account (for accessing the project repository).

### Step 1: Clone the Repository

```bash
git clone https://github.com/YOUR-GITHUB-USERNAME/Automated-SOC-Alert-Triage.git
```

### Step 2: Navigate to the Project Directory

```bash
cd Automated-SOC-Alert-Triage
```

### Step 3: Run the Project

The project uses Python standard-library modules, so no third-party package installation is required.

Run the main application from the repository root:

```bash
python -m src.main
```

### Step 4: Process a JSON Alert File

The default input file is:

```text
data/sample-alerts.json
```

To provide another supported input file:

```bash
python -m src.main --input data/sample-alerts.csv
```

### Step 5: View Generated Reports

After successful execution, inspect the generated files in:

```text
reports/
├── triage-report.json
└── triage-report.md
```

The generated reports contain the processed alert information and prioritization results.

## 11. Testing

The project includes a unit testing structure for validating important components.

Test files cover:

- Alert parsing and validation.
- Security alert classification.
- Risk scoring and severity assignment.
- End-to-end alert triage behavior.

Run the test suite from the repository root:

```bash
python -m unittest discover -s tests -v
```

**Testing status:** Run the test suite against the current implementation and review any failures before claiming that all tests pass.

## 12. Sample Output

The application is designed to generate a structured triage report containing information such as:

```text
========================================
       AUTOMATED SOC ALERT TRIAGE
========================================

Alert Processing Summary
------------------------
Total Alerts Processed: 10

Severity Distribution
---------------------
Critical : 3
High     : 4
Medium   : 1
Low      : 2

Prioritization
--------------
Alerts are sorted by priority and risk score.

Report Generation
-----------------
triage-report.json
triage-report.md

Analyst Review
--------------
Human validation required.
Incident confirmation: Not automatic.
========================================
```

*This is an illustrative output format, not a verified execution transcript. Actual totals and severity distribution depend on the input alerts and scoring configuration.*

## 13. Security Operations Use Cases

This project demonstrates concepts relevant to entry-level SOC analyst responsibilities:

- Initial security alert review.
- Event classification and prioritization.
- Risk-based investigation workflows.
- Suspicious authentication activity analysis.
- Suspicious process execution review.
- Network threat alert assessment.
- MITRE ATT&CK technique identification.
- Investigation documentation.
- Structured security reporting.

## 14. Current Scope and Limitations

The current implementation is intentionally focused on local, rule-based alert triage.

| Area | Current Implementation |
|---|---|
| Alert Input | Local JSON and CSV files |
| Classification | Predefined security indicators |
| Severity | Rule-based risk scoring |
| Threat Enrichment | Local metadata only |
| External Reputation Lookup | Not implemented |
| SIEM Integration | Not implemented |
| Live Event Collection | Not implemented |
| Incident Confirmation | Requires human validation |
| MITRE ATT&CK Mapping | Predefined indicator mappings |

The `detection-rules.json` file serves as a rule catalogue in the current implementation. The project does not independently collect endpoint telemetry or execute a live detection pipeline.

## 15. Future Enhancements

Potential future improvements include:

- Integration with Splunk or another SIEM platform.
- Automated ingestion of Windows Security and Sysmon events.
- External threat intelligence enrichment.
- IP reputation and malicious URL investigation.
- Configurable detection-rule execution.
- Machine learning-based alert prioritization.
- Interactive SOC analyst dashboard.
- Alert deduplication and correlation.
- Case management and investigation tracking.
- Automated notification and escalation workflows.

These are proposed enhancements and are not claimed as implemented features.

## 16. Screenshots and Project Evidence

The `screenshots/` directory documents the project's implementation workflow, including:

- Project structure and development environment.
- Sample alert input.
- Alert processing.
- Severity scoring and classification.
- MITRE ATT&CK mapping.
- Generated triage reports.

Refer to the screenshots directory for the corresponding project visuals.

## 17. Learning Outcomes

Through this project, the following practical cybersecurity and development concepts are demonstrated:

- Understanding first-level SOC alert triage.
- Developing modular Python security utilities.
- Working with structured security event data.
- Implementing rule-based classification.
- Designing risk-based severity scoring.
- Applying MITRE ATT&CK mappings.
- Generating investigation-ready reports.
- Organizing a cybersecurity project for documentation and testing.

## 18. Author

**Developed as a hands-on Blue Team and SOC automation portfolio project.**

Focus Areas:

- Security Operations Center (SOC)
- Security Alert Triage
- Threat Detection Concepts
- Log Analysis
- Incident Investigation
- Python Automation
- MITRE ATT&CK Framework

## 19. License

This project is distributed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

**Disclaimer:** This project is intended for educational, research, and cybersecurity portfolio purposes. Sample alerts are synthetic. The automated triage results are intended to support analyst review and must not be treated as confirmation of a security incident.
