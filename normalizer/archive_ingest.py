#!/usr/bin/env python3
"""NullGuard persistent Windows network ingestion."""

import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "correlation")
)

from network_rules import detect
from ingest import DB_PATH, normalize
from windows_decision_store import evaluate_once, require_ready, valid_sysmon_event


def handle_event(conn, event):
    if not valid_sysmon_event(event):
        return

    win = event.get("data", {}).get("win", {})
    system = win.get("system", {})
    data = win.get("eventdata", {})

    if system.get("providerName") != "Microsoft-Windows-Sysmon":
        return

    if str(system.get("eventID")) != "3":
        return

    if str(data.get("initiated", "")).lower() != "true":
        return

    def make_row(detection):
        enriched = dict(event)

        enriched["rule"] = {
            "id": detection["rule_id"],
            "level": detection["severity"],
            "description": detection["description"]
        }

        enriched["nullguard"] = {
            "classification": detection["classification"],
            "source_network_event_id": event.get("id")
        }

        raw = json.dumps(
            enriched, ensure_ascii=False
        ).encode("utf-8")

        return normalize(enriched, raw)

    decision = evaluate_once(
        conn,
        "network",
        event,
        lambda: detect(event),
        make_row
    )

    if decision == "alert":
        print(
            "INSERTED | network | "
            f"destination={data.get('destinationIp')}",
            flush=True
        )

    return decision


def main():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA journal_mode = WAL")

    try:
        require_ready(conn)

        for raw in sys.stdin.buffer:
            try:
                event = json.loads(
                    raw.decode("utf-8", errors="replace")
                )
            except ValueError:
                continue

            if isinstance(event, dict):
                handle_event(conn, event)

    finally:
        conn.close()


if __name__ == "__main__":
    main()
