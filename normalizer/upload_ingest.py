#!/usr/bin/env python3
"""NullGuard: Streaming rule-based upload correlation."""

import hashlib
import json
import sqlite3
import sys
from collections import deque
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "correlation"))

from process_network import event_time, ZERO_GUID
from upload_rules import detect_upload
from ingest import DB_PATH, normalize
from live import INSERT_SQL, COLUMNS
from windows_decision_store import evaluate_once, require_ready, valid_sysmon_event

WINDOW = 300
RETENTION = 1800
DRY_RUN = "--dry-run" in sys.argv
EVENT_ID_INDEX = COLUMNS.index("event_id")

cache = {}
latest_time = None
processed = 0


def emit(process_event, network_event, conn):
    process = process_event["data"]["win"]["eventdata"]
    network = network_event["data"]["win"]["eventdata"]

    start = event_time(process_event)
    end = event_time(network_event)

    if start is None or end is None:
        return

    age = (end - start).total_seconds()

    if not 0 <= age <= WINDOW:
        return

    agent = str(network_event["agent"]["id"])
    guid = str(network["processGuid"]).lower()

    correlation = {
        "agent_id": agent,
        "process_guid": guid,
        "image": process.get("image"),
        "command_line": process.get("commandLine"),
        "destination_ip": network.get("destinationIp"),
        "destination_port": network.get("destinationPort"),
        "age_seconds": round(age, 2),
    }

    if DRY_RUN:
        detection = detect_upload(correlation)

        if detection is not None:
            print(
                f"DETECTED | rule={detection['rule_id']} | "
                f"destination={detection['destination_ip']}",
                flush=True
            )

        return

    def make_row(detection):
        enriched = dict(network_event)

        enriched["rule"] = {
            "id": detection["rule_id"],
            "level": detection["severity"],
            "description": detection["description"],
            "mitre": {"id": detection["mitre_ids"]}
        }

        enriched["nullguard"] = {
            "classification": detection["classification"],
            "process_guid": guid,
            "command_line": detection["command_line"],
            "correlation_age_seconds": round(age, 2),
            "source_process_event_id": process_event.get("id"),
            "source_network_event_id": network_event.get("id")
        }

        raw = json.dumps(
            enriched, ensure_ascii=False
        ).encode("utf-8")

        return normalize(enriched, raw)

    decision = evaluate_once(
        conn,
        "upload",
        network_event,
        lambda: detect_upload(correlation),
        make_row
    )

    if decision == "alert":
        print(
            "INSERTED | upload | "
            f"destination={correlation['destination_ip']}",
            flush=True
        )

    return decision



def main():
    global latest_time, processed

    conn = None

    if not DRY_RUN:
        conn = sqlite3.connect(DB_PATH, timeout=30)
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA journal_mode = WAL")
        require_ready(conn)

    try:
        for raw in sys.stdin.buffer:
            try:
                event = json.loads(
                    raw.decode("utf-8", errors="replace")
                )
            except (ValueError, UnicodeDecodeError):
                continue

            if not valid_sysmon_event(event):
                continue

            win = event.get("data", {}).get("win", {})
            system = win.get("system", {})
            data = win.get("eventdata", {})

            if system.get("providerName") != "Microsoft-Windows-Sysmon":
                continue

            event_id = str(system.get("eventID"))
            if event_id not in ("1", "3"):
                continue

            guid = str(data.get("processGuid", "")).lower()
            agent = str(event.get("agent", {}).get("id", ""))

            if not agent or not guid or guid == ZERO_GUID:
                continue

            when = event_time(event)
            if when is None:
                continue

            if latest_time is None or when > latest_time:
                latest_time = when

            key = (agent, guid)

            if key not in cache:
                cache[key] = {
                    "processes": deque(maxlen=10),
                    "networks": deque(maxlen=10),
                    "last": when,
                }

            entry = cache[key]
            entry["last"] = max(entry["last"], when)

            if event_id == "1":
                for network_event in entry["networks"]:
                    emit(event, network_event, conn)

                entry["processes"].append(event)

            else:
                if str(data.get("initiated", "")).lower() != "true":
                    continue

                for process_event in entry["processes"]:
                    emit(process_event, event, conn)

                entry["networks"].append(event)

            processed += 1

            if processed % 500 == 0:
                cutoff = latest_time - timedelta(seconds=RETENTION)

                for old_key in list(cache):
                    if cache[old_key]["last"] < cutoff:
                        del cache[old_key]

    finally:
        if conn:
            conn.close()


if __name__ == "__main__":
    main()
