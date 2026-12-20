#!/usr/bin/env python3
"""NullGuard Linux rule-based alert ingestion."""

import argparse
import hashlib
import json
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "correlation"))

from linux_detection import detect_upload

DEFAULT_DB = ROOT / "database/nullguard.db"

SQL_SELECT = """
SELECT event_id, timestamp_utc, agent_id, hostname, actor_uid,
       process_name, destination_ip, raw_json
FROM events
WHERE category = 'LINUX'
  AND location = 'linux_ebpf'
  AND event_code = 'linux_upload_connection_candidate'
ORDER BY timestamp_utc
"""

SQL_INSERT = """
INSERT OR IGNORE INTO events (
    event_id, timestamp_utc, category, agent_id, hostname, location,
    event_code, rule_id, severity, description, actor_uid,
    destination_ip, process_name, action, mitre_ids, raw_json
) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
"""


def make_row(source_row, detection):
    source_id, timestamp, agent, host, uid, process, destination, raw = source_row

    digest = hashlib.sha256(
        source_id.encode("utf-8")
    ).hexdigest()[:24]

    try:
        original = json.loads(raw)
    except (TypeError, ValueError):
        original = None

    details = {
        "source": "nullguard_linux_detection",
        "source_event_id": source_id,
        "source_event": original,
        "rule_id": detection["rule_id"],
        "classification": detection["classification"],
        "destination_port": detection["destination_port"],
        "transfer_confirmed": False
    }

    return (
        f"NG-LINUX-ALERT-{digest}",
        timestamp,
        "LINUX",
        agent,
        host,
        "nullguard_linux_detection",
        "linux_upload_alert",
        detection["rule_id"],
        detection["severity"],
        detection["description"],
        uid,
        detection["destination_ip"],
        process,
        detection["classification"],
        json.dumps(detection["mitre_ids"]),
        json.dumps(details, ensure_ascii=False)
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if not args.db.is_file():
        parser.error(f"Database missing: {args.db}")

    with sqlite3.connect(args.db, timeout=30) as conn:
        conn.execute("PRAGMA busy_timeout=30000")

        sources = conn.execute(SQL_SELECT).fetchall()
        rows = []
        invalid = 0

        for source in sources:
            try:
                event = json.loads(source[7])
                detection = detect_upload(event)

                if detection is not None:
                    rows.append(make_row(source, detection))

            except (TypeError, ValueError, KeyError):
                invalid += 1

        print("=== NG-LINUX-019 ===")
        print("Candidates read:", len(sources))
        print("Security alerts matched:", len(rows))
        print("Invalid candidates:", invalid)

        if args.dry_run:
            for row in rows:
                print(
                    f"MATCH | rule={row[7]} | "
                    f"destination={row[11]}"
                )

            print("DRY RUN — SQLite unchanged")
            return

        with conn:
            inserted = sum(
                conn.execute(SQL_INSERT, row).rowcount
                for row in rows
            )

        print("Inserted:", inserted)
        print("Duplicates skipped:", len(rows) - inserted)
        print(
            "Integrity:",
            conn.execute("PRAGMA quick_check").fetchone()[0]
        )


if __name__ == "__main__":
    main()
