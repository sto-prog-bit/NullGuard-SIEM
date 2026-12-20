#!/usr/bin/env python3
"""NullGuard: Rule-based Sysmon process/network correlation."""

from datetime import datetime, timezone

ZERO_GUID = "{00000000-0000-0000-0000-000000000000}"


def event_time(event):
    win = event.get("data", {}).get("win", {})
    value = win.get("eventdata", {}).get("utcTime")

    if value:
        try:
            return datetime.fromisoformat(
                value.replace("Z", "+00:00")
            ).replace(tzinfo=timezone.utc)
        except (ValueError, AttributeError):
            pass

    value = event.get("timestamp", "")
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def correlate(events, marker=None, window_seconds=300):
    processes = {}
    connections = []

    for event in events:
        if not isinstance(event, dict):
            continue

        win = event.get("data", {}).get("win", {})
        system = win.get("system", {})
        data = win.get("eventdata", {})

        if system.get("providerName") != "Microsoft-Windows-Sysmon":
            continue

        guid = str(data.get("processGuid", "")).lower()
        if not guid or guid == ZERO_GUID:
            continue

        agent_id = str(event.get("agent", {}).get("id", ""))
        if not agent_id:
            continue

        key = (agent_id, guid)
        when = event_time(event)
        event_id = str(system.get("eventID"))

        if event_id == "1":
            processes.setdefault(key, []).append((when, data))

        elif event_id == "3":
            if str(data.get("initiated", "")).lower() == "true":
                connections.append((key, when, data))

    results = []

    for key, network_time, network in connections:
        for process_time, process in processes.get(key, []):
            command = str(process.get("commandLine", ""))

            if marker and marker not in command:
                continue

            if process_time is None or network_time is None:
                continue

            age = (network_time - process_time).total_seconds()

            if not 0 <= age <= window_seconds:
                continue

            results.append({
                "agent_id": key[0],
                "process_guid": key[1],
                "image": process.get("image"),
                "command_line": command,
                "destination_ip": network.get("destinationIp"),
                "destination_port": network.get("destinationPort"),
                "age_seconds": round(age, 2),
                "classification": "process_network_correlation"
            })

    return results
