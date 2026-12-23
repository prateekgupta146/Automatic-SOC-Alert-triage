# MITRE ATT&CK Mapping

## 1. Introduction

MITRE ATT&CK is a globally recognized knowledge base describing adversary tactics, techniques, and procedures.

The Automated SOC Alert Triage system incorporates MITRE ATT&CK mapping to provide additional context about suspicious activities identified during alert processing.

## 2. Purpose of ATT&CK Integration

The integration helps SOC analysts:

- Understand potential adversary behavior.
- Identify relevant attack techniques.
- Organize security alerts by threat behavior.
- Improve investigation context.
- Connect detection findings with established cybersecurity knowledge.

## 3. Example Technique Mapping

| Alert Scenario | ATT&CK Technique | Technique ID |
|---|---|---|
| Suspicious PowerShell execution | PowerShell | T1059.001 |
| Repeated password guessing | Brute Force | T1110 |
| Suspicious account discovery | Account Discovery | T1087 |
| Suspicious process injection | Process Injection | T1055 |
| Unusual Windows service creation | System Services | T1569.002 |
| Suspicious scheduled task creation | Scheduled Task/Job | T1053 |

These mappings are illustrative examples. Actual mappings must be supported by the observed behavior and relevant detection evidence.

## 4. Mapping Methodology

The MITRE mapping module uses predefined mappings between alert categories, observed behaviors, and ATT&CK techniques.

The process includes:

1. Identify the classified alert.
2. Examine relevant event attributes.
3. Match the observed behavior with applicable ATT&CK techniques.
4. Assign the relevant technique identifier.
5. Include technique context in the triage report.

## 5. Mapping Limitations

Not every security alert can be mapped confidently to a specific ATT&CK technique.

The system should avoid assigning techniques based only on broad alert labels.

When sufficient evidence is unavailable, the alert should remain unmapped or require analyst validation.

## 6. Reference

MITRE ATT&CK:

https://attack.mitre.org/

Technique mappings should be reviewed against the official ATT&CK knowledge base as the framework evolves.
