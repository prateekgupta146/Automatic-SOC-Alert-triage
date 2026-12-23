# Automated SOC Alert Triage Report

## 1. Report Information

| Attribute | Details |
|---|---|
| Project | Automated SOC Alert Triage |
| Report Type | Automated Security Alert Assessment |
| Dataset | sample-alerts.json |
| Total Alerts | 10 |
| Processing Status | Completed |
| Review Status | Pending Analyst Validation |

## 2. Executive Summary

The Automated SOC Alert Triage system processed ten structured security alerts using configurable classification rules, weighted risk scoring, threat enrichment, and MITRE ATT&CK mapping.

The system identified alerts across authentication, process execution, network activity, reconnaissance, and persistence-related categories.

Based on the configured scoring model, the alerts were categorized into four severity levels.

The resulting priority queue highlights events that should receive greater investigation attention.

## 3. Severity Distribution

| Severity | Alert Count |
|---|---:|
| Critical | 3 |
| High | 4 |
| Medium | 1 |
| Low | 2 |
| Total | 10 |

## 4. Prioritized Alert Assessment

| Alert ID | Classification | Risk Score | Severity | Priority |
|---|---|---:|---|---:|
| SOC-ALERT-001 | Suspicious Authentication | 100 | Critical | 1 |
| SOC-ALERT-004 | Malware-Related Activity | 89 | Critical | 1 |
| SOC-ALERT-002 | Suspicious Process Execution | 85.2 | Critical | 1 |
| SOC-ALERT-006 | Privilege Escalation Indicators | 84.6 | High | 2 |
| SOC-ALERT-009 | Persistence Indicators | 79.2 | High | 2 |
| SOC-ALERT-003 | Network Threat | 77.8 | High | 2 |
| SOC-ALERT-007 | Reconnaissance Activity | 71 | High | 2 |
| SOC-ALERT-005 | Reconnaissance Activity | 66 | Medium | 3 |
| SOC-ALERT-008 | Authentication Activity | 21 | Low | 4 |
| SOC-ALERT-010 | Informational Activity | 12 | Low | 4 |

## 5. High-Priority Findings

### 5.1 SOC-ALERT-001

**Category:** Suspicious Authentication

**Severity:** Critical

**Risk Score:** 100

**Observed Activity:**

Multiple failed login attempts were recorded against an administrative account on a critical system.

**Potential Security Concern:**

The activity may indicate password-guessing or brute-force behavior.

**MITRE ATT&CK Mapping:**

- Technique: Brute Force
- Technique ID: T1110
- Tactic: Credential Access

**Recommended Investigation:**

- Review authentication event history.
- Examine source IP activity.
- Identify additional affected accounts.
- Check for successful logins following failed attempts.
- Determine whether account protection measures are required.

### 5.2 SOC-ALERT-004

**Category:** Malware-Related Activity

**Severity:** Critical

**Risk Score:** 89

**Observed Activity:**

An unexpected executable was reported as running from a temporary directory on a critical server.

**Potential Security Concern:**

Unexpected executable activity may indicate unauthorized software execution.

**MITRE ATT&CK Mapping:**

Requires analyst validation.

**Recommended Investigation:**

- Examine executable metadata.
- Review process execution history.
- Investigate parent-child process relationships.
- Correlate endpoint security telemetry.
- Validate whether the executable is authorized.

### 5.3 SOC-ALERT-002

**Category:** Suspicious Process Execution

**Severity:** Critical

**Risk Score:** 85.2

**Observed Activity:**

PowerShell execution containing encoded command arguments was detected.

**Potential Security Concern:**

Encoded PowerShell commands may be associated with suspicious script execution.

**MITRE ATT&CK Mapping:**

- Technique: PowerShell
- Technique ID: T1059.001
- Tactic: Execution

**Recommended Investigation:**

- Review the complete process command line.
- Examine parent process information.
- Correlate related PowerShell events.
- Review endpoint telemetry.
- Determine whether execution was authorized.

## 6. Additional Investigation Findings

| Alert ID | Observation | Recommended Action |
|---|---|---|
| SOC-ALERT-003 | Configured suspicious network indicator | Validate destination and network context |
| SOC-ALERT-005 | Account discovery behavior | Review account enumeration activity |
| SOC-ALERT-006 | Unexpected service creation | Examine service configuration and process history |
| SOC-ALERT-007 | Repeated network connections | Review host discovery and scanning activity |
| SOC-ALERT-008 | Single failed login | Routine authentication monitoring |
| SOC-ALERT-009 | Scheduled task creation | Validate task configuration and execution history |
| SOC-ALERT-010 | Routine system information query | Routine monitoring |

## 7. MITRE ATT&CK Summary

| Alert ID | Technique | Technique ID |
|---|---|---|
| SOC-ALERT-001 | Brute Force | T1110 |
| SOC-ALERT-002 | PowerShell | T1059.001 |
| SOC-ALERT-005 | Account Discovery | T1087 |
| SOC-ALERT-006 | Service Execution | T1569.002 |
| SOC-ALERT-007 | Network Service Discovery | T1046 |
| SOC-ALERT-009 | Scheduled Task/Job | T1053 |

Mappings are illustrative and must be validated against actual observed behavior.

## 8. Analyst Review Requirements

All critical and high-severity alerts should receive appropriate investigation attention.

The SOC analyst should:

- Validate the detection context.
- Review supporting security telemetry.
- Correlate related events.
- Determine whether the activity is authorized.
- Document investigation findings.
- Escalate confirmed incidents through the appropriate process.

## 9. Conclusion

The automated triage process successfully organized the sample alert dataset into prioritized investigation categories.

The results demonstrate how rule-based classification, risk scoring, and MITRE ATT&CK mapping can support structured SOC alert assessment.

All results remain subject to analyst validation.

---

**Report Classification:** Educational / Demonstration

**Incident Confirmation:** Not established by automated processing.
