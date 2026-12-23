# Severity Assessment and Alert Prioritization

## 1. Introduction

Severity assessment is a critical part of SOC alert triage.

It helps analysts understand the potential risk associated with a security event and determine which alerts require immediate attention.

The Automated SOC Alert Triage system uses configurable severity rules to assign risk levels to incoming alerts.

## 2. Severity Levels

### Critical

Represents alerts indicating potentially severe security activity requiring immediate investigation.

Examples:

- Strong indicators of active compromise.
- Confirmed malicious activity with significant impact.
- Critical security detections affecting important assets.

Recommended Action:

Immediate analyst review and escalation according to organizational incident response procedures.

### High

Represents alerts associated with significant suspicious activity.

Examples:

- Multiple suspicious authentication events.
- Strong malware-related indicators.
- Suspicious privileged account activity.

Recommended Action:

Prioritize investigation and correlate supporting evidence.

### Medium

Represents potentially suspicious events requiring additional validation.

Examples:

- Unusual process execution.
- Unexpected network activity.
- Isolated suspicious authentication behavior.

Recommended Action:

Investigate the event and correlate related telemetry.

### Low

Represents events with relatively limited risk indicators.

Examples:

- Informational security events.
- Low-confidence suspicious activity.
- Events requiring routine validation.

Recommended Action:

Review according to normal SOC monitoring procedures.

## 3. Risk Evaluation Factors

The severity engine considers available attributes such as:

- Detection category.
- Number of related events.
- Confidence of the detection rule.
- Asset criticality, if available.
- Threat indicator context.
- Supporting behavioral evidence.

## 4. Alert Prioritization

Alerts are organized according to their assessed severity and configured priority rules.

Recommended priority order:

1. Critical
2. High
3. Medium
4. Low

Additional factors, such as event recency and asset criticality, can be used as tie-breakers when the required information is available.

## 5. Severity Assignment Principles

Severity assignment should be:

- Consistent.
- Rule-driven.
- Explainable.
- Configurable.
- Based on available evidence.

The system must not automatically interpret missing information as evidence of malicious activity.

## 6. Important Consideration

Severity represents the estimated investigation urgency, not a confirmed determination of compromise.

SOC analysts must validate the alert and supporting evidence before making incident response decisions.
