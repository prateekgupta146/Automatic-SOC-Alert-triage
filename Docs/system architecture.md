# System Architecture

## 1. Overview:
The Automated SOC Alert Triage system follows a modular architecture in which structured security alerts are processed through multiple components.
Each component performs a specific function, allowing the application to separate alert ingestion, classification, severity evaluation, threat mapping, and report generation.

## 2. Architecture Components:

### 2.1 Alert Input Layer:
Responsible for receiving structured security alerts.

Supported input formats:
- JSON
- CSV

Sample alert sources represented in the project include:
- Windows Security Events
- Sysmon Events
- Authentication Monitoring
- Endpoint Security Alerts
- Network Security Events

These are sample data sources, not active integrations.

### 2.2 Alert Parser:
Extracts and normalizes relevant alert attributes.

Important attributes include:
- Alert ID
- Timestamp
- Source IP
- Destination IP
- Username
- Hostname
- Event Description
- Event Type
- Process Name
- Detection Indicator

### 2.3 Alert Classification Engine:
Identifies the category of each incoming alert using predefined classification rules.

Example categories:
- Suspicious Authentication
- Malware Activity
- Suspicious Process Execution
- Network Threat
- Privilege Escalation
- Reconnaissance Activity

### 2.4 Severity Assessment Engine:
Evaluates alert characteristics and assigns a severity level.

Severity levels:
- Critical
- High
- Medium
- Low

The severity engine uses configurable risk indicators and predefined rules.

### 2.5 Threat Enrichment Module:
Adds investigation context using available alert metadata and configured enrichment information.

Potential enrichment attributes include:
- Known suspicious IP indicators
- Process information
- Authentication context
- Host information
- Threat indicator descriptions

External reputation services are optional future integrations and are not assumed to be connected.

### 2.6 MITRE ATT&CK Mapper:
Associates applicable alert categories and observed behaviors with relevant MITRE ATT&CK techniques.
This mapping provides analysts with additional context about potential adversary behavior.

### 2.7 Triage Engine:
Combines classification, severity assessment, and threat context to determine the recommended handling priority.
The triage engine produces an analyst-oriented assessment rather than a confirmed incident verdict.

### 2.8 Report Generator:
Generates structured investigation outputs containing:
- Alert information
- Alert classification
- Severity level
- Priority
- MITRE ATT&CK mapping
- Investigation recommendations
- Triage assessment

## 3. Processing Architecture:
The application follows this sequence:

1. Receive structured alert data.
2. Validate incoming records.
3. Parse and normalize alert attributes.
4. Apply classification rules.
5. Evaluate risk indicators.
6. Assign severity levels.
7. Add available threat context.
8. Map relevant MITRE ATT&CK techniques.
9. Determine triage priority.
10. Generate investigation reports.

## 4. Design Principles

### Modularity:
Each major function operates as an independent Python module.

### Scalability:
The architecture supports additional detection rules and alert categories.

### Maintainability:
Detection and severity rules are maintained separately from core application logic.

### Transparency:
Every classification and severity decision should be traceable to the applicable rule.

### Human Oversight:
SOC analysts retain responsibility for validating findings and making incident response decisions.

## 5. Architecture Limitations:
The initial implementation uses structured sample alerts and local rule files.

It does not assume direct connectivity with enterprise SIEM platforms, live endpoint monitoring agents, or external threat intelligence APIs.
