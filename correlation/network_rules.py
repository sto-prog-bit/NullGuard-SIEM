#!/usr/bin/env python3
"""NullGuard rule-based outbound network detection."""

import ipaddress
import ntpath
import json
from pathlib import Path

RULE_ID = "100280"
SEVERITY = 5

TRANSFER_PROCESSES = {
    "powershell.exe",
    "pwsh.exe",
    "curl.exe",
    "scp.exe",
    "sftp.exe",
    "rsync.exe",
    "rclone.exe",
}



ALLOWLIST_PATH = (
    Path(__file__).resolve().parents[1]
    / "config/network_allowlist.json"
)

def load_allowlist():
    config = json.loads(
        ALLOWLIST_PATH.read_text(encoding="utf-8")
    )

    entries = config["destination_cidrs"]
    if not isinstance(entries, list):
        raise ValueError("destination_cidrs must be a list")

    return tuple(
        ipaddress.ip_network(entry, strict=False)
        for entry in entries
    )

DESTINATION_ALLOWLIST = load_allowlist()

DENYLIST_PATH = (
    Path(__file__).resolve().parents[1]
    / "config/network_denylist.json"
)

def load_denylist():
    config = json.loads(
        DENYLIST_PATH.read_text(encoding="utf-8")
    )
    entries = config["destination_cidrs"]
    if not isinstance(entries, list):
        raise ValueError("destination_cidrs must be a list")
    return tuple(
        ipaddress.ip_network(entry, strict=False)
        for entry in entries
    )

DESTINATION_DENYLIST = load_denylist()


def detect(event):
    win = event.get("data", {}).get("win", {})
    system = win.get("system", {})
    data = win.get("eventdata", {})

    if system.get("providerName") != "Microsoft-Windows-Sysmon":
        return None

    if str(system.get("eventID")) != "3":
        return None

    if str(data.get("initiated", "")).lower() != "true":
        return None

    image = data.get("image", "")
    process = ntpath.basename(image).lower()

    if process not in TRANSFER_PROCESSES:
        return None

    destination = data.get("destinationIp", "")

    try:
        destination_ip = ipaddress.ip_address(destination)

        if not destination_ip.is_global:
            return None

        denylisted = any(
            destination_ip in network
            for network in DESTINATION_DENYLIST
        )

        if not denylisted and any(
            destination_ip in network
            for network in DESTINATION_ALLOWLIST
        ):
            return None

    except ValueError:
        return None

    return {
        "rule_id": "100283" if denylisted else RULE_ID,
        "severity": 10 if denylisted else SEVERITY,
        "category": "WINDOWS",
        "process_name": process,
        "destination_ip": destination,
        "destination_port": data.get("destinationPort"),
        "description": (
            "NullGuard: Outbound connection from "
            f"{process} to {destination}"
        ),
        "mitre_ids": [],
        "classification": ("denylisted_destination" if denylisted else "outbound_connection_candidate"),
    }
