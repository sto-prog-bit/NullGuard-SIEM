#!/usr/bin/env python3
import json
import sqlite3
import sys
from collections import Counter

from ingest import DB_PATH, SCHEMA_PATH, normalize

COLUMNS = (
    "event_id", "timestamp_utc", "category",
    "agent_id", "hostname", "location",
    "event_code", "rule_id", "severity",
    "description", "username",
    "actor_username", "target_username", "actor_uid",
    "source_ip", "destination_ip", "process_name",
    "object_path", "action", "mitre_ids", "raw_json"
)

INSERT_SQL = (
    f"INSERT OR IGNORE INTO events ({', '.join(COLUMNS)}) "
    f"VALUES ({', '.join('?' for _ in COLUMNS)})"
)


def main():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(
        SCHEMA_PATH.read_text(encoding="utf-8")
    )

    available = {
        row[1] for row in
        conn.execute("PRAGMA table_info(events)")
    }

    if not set(COLUMNS).issubset(available):
        raise SystemExit(
            "ERROR: NG-NORM-007 schema is incomplete"
        )

    stats = Counter()

    print(
        "=== NG-NORM-008: LIVE INGESTION STARTED ===",
        flush=True
    )

    try:
        for raw in sys.stdin.buffer:
            try:
                event = json.loads(
                    raw.decode("utf-8", errors="replace")
                )
                if not isinstance(event, dict):
                    raise ValueError("JSON is not an object")

                values = normalize(event, raw)

            except (ValueError, TypeError, KeyError) as exc:
                stats["invalid"] += 1
                print(f"INVALID EVENT: {exc}", flush=True)
                continue

            # Commit each event before reading the next.
            with conn:
                result = conn.execute(INSERT_SQL, values)

            if result.rowcount == 1:
                stats["inserted"] += 1
                print(
                    f"INSERTED | {values[2]} | "
                    f"rule={values[7]} | id={values[0]}",
                    flush=True
                )
            else:
                stats["duplicates"] += 1

    except KeyboardInterrupt:
        pass

    finally:
        print(
            f"NG-NORM-008 SUMMARY: "
            f"inserted={stats['inserted']} "
            f"duplicates={stats['duplicates']} "
            f"invalid={stats['invalid']}",
            flush=True
        )
        conn.close()


if __name__ == "__main__":
    main()
