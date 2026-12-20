
# NullGuard SIEM

![Version](https://img.shields.io/badge/version-1.4-blue)
![Python](https://img.shields.io/badge/Python-3776AB)
![Wazuh](https://img.shields.io/badge/Wazuh-SIEM-blue)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey)

## Overview

NullGuard is a rule-based Security Information and Event Management (SIEM) solution designed for cross-platform threat detection, event correlation, and security incident investigation.

Built on top of Wazuh, NullGuard extends existing detection capabilities through custom security rules, native Linux telemetry collection, event normalization, a multi-stage correlation engine, and a dedicated investigation dashboard.

## Detection Engineering & Incident Investigation

Explore real-world detection logic and normalized security
events collected during controlled laboratory simulations.

| Resource | Description |
|---|---|
| [Detection Catalogue](docs/DETECTIONS.md) | Custom Windows and Linux detection rules |
| [Incident Investigations](docs/INCIDENT_INVESTIGATION.md) | Seven multi-stage correlation scenarios |
| [MITRE ATT&CK Mapping](docs/MITRE_ATTACK.md) | Recorded adversary technique annotations |
| [Windows Events](log-samples/windows/) | Windows detection samples |
| [Linux Events](log-samples/linux/) | Linux detection samples |
| [Correlated Incidents](log-samples/correlated-incidents/) | Phase-by-phase incident evidence |

### Detection Portfolio

- 16 detection samples
- 142 recorded events across selected detection rules
- 7 multi-stage incident examples
- 13 completed Phase 3 incident records

Published event samples are pseudonymized extracts
from the laboratory environment.

## Key Features

- Custom Windows and Linux detection rules
- Multi-stage security incident correlation
- Windows Security Event Log and Sysmon monitoring
- Linux eBPF and PAM telemetry
- File Integrity Monitoring (FIM)
- Process attribution and network activity monitoring
- Event normalization and deduplication
- MITRE ATT&CK technique mapping
- Noise reduction and severity classification
- Interactive security investigation dashboard

## System Architecture

NullGuard follows a modular architecture consisting of:

1. Endpoint telemetry collection
2. Wazuh detection and alert generation
3. Python-based event normalization
4. SQLite event storage
5. Multi-stage incident correlation
6. Streamlit investigation dashboard

## Technology Stack

| Technology | Purpose |
|---|---|
| Wazuh | Security monitoring and detection |
| Python | Normalization and correlation |
| SQLite | Event and incident storage |
| Streamlit | Investigation dashboard |
| Sysmon | Windows process and network telemetry |
| eBPF | Linux process and network telemetry |
| PAM | Linux authentication monitoring |
| XML | Custom Wazuh detection rules |
| MITRE ATT&CK | Threat classification |

## Detection Capabilities

- Brute-force authentication attempts
- Suspicious local account creation
- Unauthorized administrative group changes
- Suspicious PowerShell execution
- Linux privilege escalation
- Critical file modifications
- Potential data exfiltration
- Connections to denylisted destinations

## Incident Correlation

The custom correlation engine connects individual security events into multi-stage incidents using temporal relationships, endpoint context, process attribution, and predefined detection scenarios.

Incidents are progressively classified across three detection phases, providing additional context as supporting evidence becomes available.

## Evaluation

NullGuard v1.4 was evaluated through seven controlled attack scenarios and a synthetic benchmark containing 140 test cases.

The benchmark achieved:

| Metric | Result |
|---|---:|
| Accuracy | 100% |
| Precision | 100% |
| Recall | 100% |
| F1 Score | 1.00 |
| False Positives | 0 |
| False Negatives | 0 |

These results apply exclusively to the controlled benchmark and do not guarantee equivalent performance in production environments.

## Dashboard

The investigation dashboard provides:

- Security overview
- Event exploration
- Incident investigation
- Multi-stage correlation analysis
- MITRE ATT&CK coverage
- Event evidence inspection
- Evaluation metrics


### Dashboard Screenshots

![NullGuard Dashboard](screenshots/dashboard_02.webp)

![NullGuard Investigation](screenshots/dashboard_03.webp)

![NullGuard Security Monitoring](screenshots/dashboard_04.png)

![NullGuard Dashboard Analysis](screenshots/dashboard_01.webp)


## Future Development

- Dedicated server infrastructure
- Distributed endpoint monitoring
- Increased scalability
- Adaptive detection thresholds
- Behavioral analysis
- Context-aware threat detection
- Integration with the complete Wazuh stack

## Academic Context

Developed as a cybersecurity course project at Nikola Vaptsarov Naval Academy, Bulgaria.

Final academic grade: Excellent (6.00/6.00).

The project will serve as the foundation for further research into adaptive SIEM systems and behavioral threat detection.

## Author

**Stoyan Vasilev**

Cybersecurity Student | CompTIA Security+ Certified | Senior Technical Support Specialist


## Documentation

- [Installation Guide](docs/INSTALLATION.md)
- [Known Limitations](docs/LIMITATIONS.md)
- [Evaluation Evidence](dashboard/NullGuard-Dashboard-v1.4/evidence/README.md)
