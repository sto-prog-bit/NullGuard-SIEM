#!/usr/bin/env python3
"""NullGuard: Live Linux eBPF telemetry and detection ingestion."""

import json
import sqlite3
import sys
from datetime import datetime, timezone, timedelta

from linux_ebpf_ingest import COLUMNS, DEFAULT_DB, normalize
from linux_detection_ingest import (
    SQL_INSERT as ALERT_INSERT,
    make_row,
)
from linux_decision_store import evaluate_once

TELEMETRY_INSERT = (
    "INSERT OR IGNORE INTO events ("
    + ",".join(COLUMNS)
    + ") VALUES ("
    + ",".join("?" for _ in COLUMNS)
    + ")"
)

processes = {}


def main():
    if not DEFAULT_DB.is_file():
        raise FileNotFoundError(f"Database missing: {DEFAULT_DB}")

    with sqlite3.connect(DEFAULT_DB, timeout=30) as conn:
        conn.execute("PRAGMA busy_timeout=30000")

        print("NG-LIVE | Linux eBPF ingestion started", flush=True)

        for raw in sys.stdin:
            try:
                event = json.loads(raw)
                if not isinstance(event, dict):
                    continue

                row = normalize(event, processes)

                # Prevent unbounded process cache growth.
                if len(processes) > 2048:
                    cutoff = datetime.now(timezone.utc) - timedelta(
                        seconds=300
                    )
                    for pid in list(processes):
                        if processes[pid][0] < cutoff:
                            del processes[pid]

                detection = None

                with conn:
                    inserted = conn.execute(
                        TELEMETRY_INSERT, row
                    ).rowcount

                    alert_inserted = 0

                    if event.get("event_type") == (
                        "linux_upload_connection_candidate"
                    ):
                        source = (
                            row[0],
                            row[1],
                            row[3],
                            row[4],
                            row[13],
                            row[16],
                            row[15],
                            row[20],
                        )

                        detection, alert_inserted = evaluate_once(
                            conn, source, event
                        )

                if inserted:
                    print(
                        f"NG-LIVE | EVENT | "
                        f"type={event['event_type']} | "
                        f"pid={event.get('pid')}",
                        flush=True
                    )

                if alert_inserted:
                    print(
                        f"NG-LIVE | ALERT | "
                        f"rule={detection['rule_id']} | "
                        f"destination={detection['destination_ip']}",
                        flush=True
                    )

            except (ValueError, KeyError, TypeError) as error:
                print(
                    f"NG-LIVE | INVALID EVENT | {error}",
                    file=sys.stderr,
                    flush=True
                )

            except sqlite3.Error as error:
                print(
                    f"NG-LIVE | DATABASE ERROR | {error}",
                    file=sys.stderr,
                    flush=True
                )
                raise


if __name__ == "__main__":
    main()
