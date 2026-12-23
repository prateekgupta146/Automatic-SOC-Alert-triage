# Alert Triage Workflow

## 1. Introduction

Alert triage is an important SOC operation that involves reviewing incoming security alerts, evaluating their potential risk, and determining which events require further investigation.

The Automated SOC Alert Triage system implements a structured workflow to streamline the initial assessment process.

## 2. Workflow Stages

### Stage 1: Alert Ingestion

The system receives structured security alert records through JSON or CSV input files.

Each record contains relevant information about a security event.

### Stage 2: Alert Validation

The alert parser validates the incoming data.

It checks:

- Required fields
- Data format
- Timestamp validity
- Missing values
- Invalid or inconsistent attributes

Invalid records are handled separately rather than silently accepted.

### Stage 3: Alert Classification

The classification engine evaluates alert attributes and assigns an appropriate category.

Examples:

- Multiple failed authentication attempts → Suspicious Authentication
- Suspicious executable activity → Potential Malware Activity
- Unusual process execution → Suspicious Process Execution
- Unusual network connection → Potential Network Threat

### Stage 4: Severity Assessment

The severity engine evaluates predefined risk indicators.

It considers factors such as:

- Alert category
- Number of suspicious events
- Asset importance, when provided
- Known threat indicators
- Available behavioral evidence

### Stage 5: Threat Context and Enrichment

The system examines available metadata to provide additional investigation context.

Only information available in the input data or configured enrichment sources is used.

### Stage 6: MITRE ATT&CK Mapping

The system maps applicable suspicious behaviors to relevant MITRE ATT&CK techniques.

The mapping is based on observed behavior and should not be interpreted as proof of adversary activity.

### Stage 7: Alert Prioritization

The triage engine assigns a recommended investigation priority.

Higher-risk alerts are placed ahead of lower-risk alerts.

### Stage 8: Investigation Recommendations

The system generates recommended investigation actions for the SOC analyst.

Examples include:

- Review authentication history.
- Examine associated endpoint events.
- Investigate suspicious process execution.
- Validate source IP activity.
- Correlate related security events.
- Review affected host information.

### Stage 9: Report Generation

The system generates a structured triage report containing the alert details, classification, severity, priority, threat context, and recommended next steps.

## 3. Final Output

Each processed alert should contain:

| Field | Description |
|---|---|
| Alert ID | Unique alert identifier |
| Category | Assigned alert category |
| Severity | Assessed severity |
| Priority | Recommended handling priority |
| MITRE Technique | Applicable ATT&CK technique |
| Triage Status | Initial assessment status |
| Investigation Notes | Supporting observations |
| Recommended Action | Suggested analyst action |

## 4. Human Analyst Review

Automation supports initial alert assessment, but final security decisions require analyst validation.

SOC analysts should:

- Validate alert context.
- Review supporting evidence.
- Correlate related events.
- Identify false positives.
- Escalate confirmed or highly suspicious activity.
- Document investigation findings.

## 5. Workflow Objective

The objective is to establish a consistent and repeatable alert triage process that helps SOC analysts prioritize security events and focus their investigation efforts.
