#!/usr/bin/env python3
"""NullGuard: Suspicious outbound file upload detection."""

import ipaddress
import ntpath
import re

import network_rules

RULE_ID = "100281"
SEVERITY = 8

CURL_PATTERNS = (
    r"(?:^|\s)(?:--upload-file|-T)(?=\s|=)",
    r"(?:^|\s)--data-binary(?:=|\s+)\s*['\"]?@",
    r"(?:^|\s)(?:-F|--form)(?:=|\s+)\s*['\"]?[^=\s]+=@",
)


def detect_upload(correlation):
    command = str(correlation.get("command_line") or "")
    image = ntpath.basename(
        str(correlation.get("image") or "")
    ).lower()

    destination = str(correlation.get("destination_ip") or "")

    try:
        address = ipaddress.ip_address(destination)
        if not address.is_global:
            return None
    except ValueError:
        return None

    allowed = any(
        address in net
        for net in getattr(
            network_rules, "DESTINATION_ALLOWLIST", ()
        )
    )

    denied = any(
        address in net
        for net in getattr(
            network_rules, "DESTINATION_DENYLIST", ()
        )
    )

    if allowed and not denied:
        return None

    upload = False

    if image == "curl.exe":
        upload = any(
            re.search(pattern, command, re.IGNORECASE)
            for pattern in CURL_PATTERNS
        )

    elif image in ("powershell.exe", "pwsh.exe"):
        upload = bool(
            re.search(
                r"\bInvoke-(?:WebRequest|RestMethod)\b",
                command, re.IGNORECASE
            )
            and re.search(
                r"-Method\s+(?:Put|Post)\b",
                command, re.IGNORECASE
            )
            and re.search(
                r"-InFile(?:\s+|=)",
                command, re.IGNORECASE
            )
        )

    if not upload:
        return None

    return {
        "rule_id": "100284" if denied else RULE_ID,
        "severity": 12 if denied else SEVERITY,
        "description": (
            "NullGuard: File upload to denylisted destination"
            if denied else "NullGuard: Suspected outbound file upload"
        ),
        "classification": (
            "upload_to_denylisted_destination"
            if denied else "suspected_file_upload"
        ),
        "mitre_ids": ["T1048"],
        "agent_id": correlation.get("agent_id"),
        "process_guid": correlation.get("process_guid"),
        "process_name": image,
        "command_line": command,
        "destination_ip": destination,
        "destination_port": correlation.get("destination_port"),
    }
