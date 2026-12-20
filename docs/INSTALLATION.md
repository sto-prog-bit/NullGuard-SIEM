# NullGuard SIEM — Installation Guide

## Overview

NullGuard extends Wazuh with custom detection rules,
event normalization, endpoint telemetry, incident
correlation and a Streamlit investigation dashboard.

## Reference Environment

- Windows 11
- Ubuntu running under WSL2
- Wazuh Manager
- Wazuh Agent for Windows
- Sysmon
- Python 3.12
- SQLite
- bpftrace 0.24.2
- systemd

## Clone the Repository

    git clone https://github.com/sto-prog-bit/NullGuard-SIEM.git
    cd NullGuard-SIEM

## Python Environment

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt

## Network Policy Configuration

    cp config/network_allowlist.example.json config/network_allowlist.json
    cp config/network_denylist.example.json config/network_denylist.json

Replace the example CIDR ranges with the appropriate
network policies for your environment.

Denylisted destinations take precedence over
allowlisted destinations.

## Wazuh Integration

Custom XML detection rules are located in rules/wazuh/.

Review rule IDs and dependencies against the installed
Wazuh ruleset before deployment.

## Linux Telemetry

The Linux telemetry components require compatible
kernel tracing capabilities, bpftrace and appropriate
privileges.

Deployment templates are located in deployment/.

The reference configuration assumes a dedicated
nullguard service account.

## Incident Correlation

The correlation engine is located in:

deployment/opt/nullguard/correlation-v2.4-pam/

Configure correlation.env using the supplied example.
Adjust database paths, timestamps and monitored
directories before enabling the service.

## Automated Tests

Dashboard tests:

    cd dashboard/NullGuard-Dashboard-v1.4
    python3 -B -m unittest discover -v

Network policy tests from the repository root:

    python3 -B tests/test_ip_policy.py

## Deployment Status

This release documents a controlled laboratory
implementation. Full deployment requires environment-specific
configuration of Wazuh, telemetry collectors,
database initialization and systemd services.

Clean-machine deployment has not yet been validated.
