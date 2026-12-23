# Alert Classification

## 1. Introduction

Alert classification is the process of categorizing security alerts based on their characteristics, observed behavior, and available event information.

The Automated SOC Alert Triage system uses predefined classification rules to organize security events into meaningful categories.

## 2. Classification Categories

### 2.1 Suspicious Authentication Activity

Identifies potentially abnormal authentication behavior.

Examples:

- Repeated failed login attempts.
- Suspicious login patterns.
- Unusual authentication activity.
- Potential account compromise indicators.

### 2.2 Malware-Related Activity

Identifies alerts associated with potential malicious software execution.

Examples:

- Suspicious executable behavior.
- Known malware indicators.
- Unexpected process activity.
- Suspicious file execution.

### 2.3 Suspicious Process Execution

Identifies potentially abnormal process activity on monitored systems.

Examples:

- Unusual PowerShell execution.
- Suspicious command-line arguments.
- Unexpected parent-child process relationships.
- Unusual executable activity.

### 2.4 Network Threat Activity

Identifies potentially suspicious network-related events.

Examples:

- Connections to known suspicious IP indicators.
- Unusual outbound connections.
- Unexpected network communication.
- Suspicious connection patterns.

### 2.5 Privilege Escalation Indicators

Identifies activities that may indicate attempts to obtain elevated privileges.

Examples:

- Unexpected administrative activity.
- Suspicious privilege changes.
- Unusual privileged account behavior.

### 2.6 Reconnaissance Activity

Identifies potential information-gathering behavior.

Examples:

- Unusual scanning activity.
- Repeated connection attempts.
- Suspicious host discovery patterns.

## 3. Classification Methodology

The classification engine evaluates the available alert attributes against predefined rules.

The classification process considers:

- Event description.
- Event type.
- Process information.
- Authentication information.
- Network indicators.
- Detection rule identifiers.

The system assigns a category when sufficient matching information is available.

Alerts without a reliable classification should be assigned an Unknown or Unclassified category for analyst review.

## 4. Classification Accuracy

Classification results depend on:

- Quality of input data.
- Completeness of alert attributes.
- Accuracy of detection rules.
- Availability of supporting evidence.
- Proper rule configuration.

A classification label alone does not establish that malicious activity has occurred.

## 5. SOC Analyst Responsibilities

Analysts should review the classification result and verify it against supporting evidence.

If the classification is incorrect or insufficient, the analyst should document the discrepancy and recommend rule improvements.
