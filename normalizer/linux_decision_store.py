#!/usr/bin/env python3

import json
import sqlite3
import sys
from datetime import datetime, timezone

from linux_ebpf_ingest import DEFAULT_DB
from linux_detection_ingest import SQL_INSERT, make_row
from linux_detection import detect_upload

DDL = """
CREATE TABLE linux_upload_decisions (
    source_event_id TEXT PRIMARY KEY,
    decision TEXT NOT NULL
        CHECK (decision IN ('alert', 'suppressed', 'legacy')),
    rule_id INTEGER,
    evaluated_at_utc TEXT NOT NULL
)
"""

def timestamp():
    return datetime.now(timezone.utc).isoformat()


def initialize():
    with sqlite3.connect(DEFAULT_DB, timeout=30) as conn:
        conn.execute("BEGIN IMMEDIATE")

        conn.execute(DDL)

        inserted = conn.execute("""
            INSERT INTO linux_upload_decisions (
                source_event_id,
                decision,
                rule_id,
                evaluated_at_utc
            )
            SELECT event_id, 'legacy', NULL, ?
            FROM events
            WHERE category = 'LINUX'
              AND event_code =
                  'linux_upload_connection_candidate'
        """, (timestamp(),)).rowcount

    print("LEGACY CANDIDATES:", inserted)
    print("DECISION STORE INITIALIZATION: PASS")


def evaluate_once(conn, source, event):
    source_id = source[0]

    existing = conn.execute("""
        SELECT decision
        FROM linux_upload_decisions
        WHERE source_event_id = ?
    """, (source_id,)).fetchone()

    if existing is not None:
        return None, 0

    detection = detect_upload(event)
    inserted = 0

    if detection:
        alert_row = make_row(source, detection)

        inserted = conn.execute(
            SQL_INSERT, alert_row
        ).rowcount

    conn.execute("""
        INSERT INTO linux_upload_decisions (
            source_event_id,
            decision,
            rule_id,
            evaluated_at_utc
        ) VALUES (?, ?, ?, ?)
    """, (
        source_id,
        "alert" if detection else "suppressed",
        detection["rule_id"] if detection else None,
        timestamp()
    ))

    return detection, inserted


def recover():
    evaluated = 0
    alerts = 0
    suppressed = 0

    with sqlite3.connect(DEFAULT_DB, timeout=30) as conn:
        conn.execute("BEGIN IMMEDIATE")

        pending = conn.execute("""
            SELECT
                e.event_id,
                e.timestamp_utc,
                e.agent_id,
                e.hostname,
                e.actor_uid,
                e.process_name,
                e.destination_ip,
                e.raw_json
            FROM events e
            WHERE e.category = 'LINUX'
              AND e.event_code =
                  'linux_upload_connection_candidate'
              AND NOT EXISTS (
                  SELECT 1
                  FROM linux_upload_decisions d
                  WHERE d.source_event_id = e.event_id
              )
            ORDER BY e.timestamp_utc
        """).fetchall()

        for source in pending:
            event = json.loads(source[7])

            detection, inserted = evaluate_once(
                conn, source, event
            )

            evaluated += 1
            alerts += inserted

            if detection is None:
                suppressed += 1

    print("=== NULLGUARD DECISION RECOVERY ===")
    print("New evaluations:", evaluated)
    print("New alerts:", alerts)
    print("Suppressed:", suppressed)
    print("RECOVERY: PASS")


if __name__ == "__main__":
    if "--init" in sys.argv:
        initialize()
    else:
        recover()
