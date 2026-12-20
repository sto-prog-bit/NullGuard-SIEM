#!/usr/bin/env python3
"""NullGuard rule-based Linux upload detection."""

import ipaddress
from pathlib import PurePosixPath
from network_rules import DESTINATION_ALLOWLIST, DESTINATION_DENYLIST


def detect_upload(event):
    if not isinstance(event, dict):
        return None

    if (
        event.get("source") != "linux_ebpf"
        or event.get("event_type") != "linux_upload_connection_candidate"
        or event.get("correlation") != "execve_pid_tcp"
        or event.get("transfer_confirmed") is not False
    ):
        return None

    process = PurePosixPath(
        str(event.get("process_name") or "")
    ).name.lower()

    # Current collector validates curl upload flags.
    if process != "curl":
        return None

    try:
        address = ipaddress.ip_address(event["destination_ip"])
        port = int(event["destination_port"])
    except (ValueError, KeyError, TypeError):
        return None

    if not address.is_global or not (1 <= port <= 65535):
        return None

    family = "IPv4" if address.version == 4 else "IPv6"
    if event.get("address_family") != family:
        return None

    denied = any(
        address in network
        for network in DESTINATION_DENYLIST
    )

    allowed = any(
        address in network
        for network in DESTINATION_ALLOWLIST
    )

    if allowed and not denied:
        return None

    return {
        "rule_id": 100291 if denied else 100290,
        "severity": 12 if denied else 8,
        "classification": (
            "linux_upload_to_denylisted_destination"
            if denied else "linux_suspected_outbound_upload"
        ),
        "description": (
            "NullGuard: Linux upload command with TCP attempt "
            "to denylisted IP; transfer not confirmed"
            if denied else
            "NullGuard: Linux upload command with TCP attempt "
            "to public IP; transfer not confirmed"
        ),
        "destination_ip": str(address),
        "destination_port": port,
        "process_name": process,
        "mitre_ids": ["T1048"]
    }
