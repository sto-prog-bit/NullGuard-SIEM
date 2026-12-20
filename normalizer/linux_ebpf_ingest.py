#!/usr/bin/env python3
import argparse
import hashlib
import ipaddress
import json
import socket
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOG = ROOT / "logs/linux_ebpf_events.jsonl"
DEFAULT_DB = ROOT / "database/nullguard.db"

COLUMNS = (
    "event_id", "timestamp_utc", "category", "agent_id",
    "hostname", "location", "event_code", "rule_id",
    "severity", "description", "username", "actor_username",
    "target_username", "actor_uid", "source_ip",
    "destination_ip", "process_name", "object_path",
    "action", "mitre_ids", "raw_json"
)

EVENT_TYPES = {
    "linux_process_fork": ("fork", "Linux process fork lineage"),
    "linux_process_execution": ("execve", "Linux process execution"),
    "linux_tcp_connection_attempt": ("tcp_connect_attempt", "Linux TCP connection attempt"),
    "linux_upload_connection_candidate": (
        "upload_candidate", "Linux upload/network candidate; transfer unconfirmed"
    )
}

def normalize(event, processes):
    kind = event["event_type"]
    if event.get("source") != "linux_ebpf" or kind not in EVENT_TYPES:
        raise ValueError("Unsupported event source/type")

    stamp = datetime.fromisoformat(
        event["timestamp_utc"].replace("Z", "+00:00")
    )
    if stamp.tzinfo is None:
        raise ValueError("Timestamp has no timezone")
    stamp = stamp.astimezone(timezone.utc)

    pid = int(event["pid"])
    if pid < 0:
        raise ValueError("Invalid PID")

    process = event.get("process_name")
    uid = event.get("uid")
    destination = event.get("destination_ip")

    enriched = event.get("context_version") == 3
    if kind == "linux_process_execution":
        if not isinstance(process, str) or not process:
            raise ValueError("Missing executable")
        if not enriched:
            processes[pid] = (stamp, process, uid)

    elif kind == 'linux_process_fork':
        if event.get('context_version') != 3 or event.get('observation') != 'sched_process_fork':
            raise ValueError('Invalid fork observation')
        k,l,start,pk,pl,ps,ns=(int(event[x]) for x in ('kernel_pid','local_pid','process_start_ns','kernel_ppid','local_ppid','parent_start_ns','pid_namespace'))
        prefix=f"{event['boot_id']}:{ns}:"
        if min(k,l,start,pk,pl,ps,ns)<=0 or k==pk or l==pl or ps>start or pid!=k or event.get('process_identity')!=f'{prefix}{l}:{start}' or event.get('parent_process_identity')!=f'{prefix}{pl}:{ps}':
            raise ValueError('Invalid fork identity')
    else:
        port = int(event["destination_port"])
        if not 0 <= port <= 65535:
            raise ValueError("Invalid port")

        address = ipaddress.ip_address(destination)
        expected = 4 if event["address_family"] == "IPv4" else 6
        if address.version != expected:
            raise ValueError("Address family mismatch")

        # Enrich a network event only from a preceding, recent exec event.
        previous = None if enriched else processes.get(pid)
        if previous:
            observed, executable, previous_uid = previous
            age = (stamp - observed).total_seconds()
            if 0 <= age <= 300:
                process = process or executable
                uid = uid if uid is not None else previous_uid

    canonical = json.dumps(
        event, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    event_id = "NG-EBPF-" + hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()

    action, description = EVENT_TYPES[kind]

    return (
        event_id,
        stamp.isoformat(timespec="milliseconds"),
        "LINUX",
        "000",
        socket.gethostname(),
        "linux_ebpf",
        kind,
        None,  # Wazuh rule_id: telemetry, not a detection alert
        None,  # Severity assigned by later detection logic
        description,
        None,
        None,
        None,
        str(uid) if uid is not None else None,
        None,
        destination,
        process,
        None,
        action,
        "[]",
        json.dumps(event, ensure_ascii=False)
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, default=DEFAULT_LOG)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if not args.source.is_file():
        parser.error(f"Source file not found: {args.source}")

    processes = {}
    rows = []
    counts = Counter()

    with args.source.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError("Not a JSON object")
                row = normalize(event, processes)
                rows.append(row)
                counts[event["event_type"]] += 1
            except (ValueError, KeyError, TypeError) as error:
                print(f"Skipped line {line_number}: {error}")
                counts["invalid"] += 1

    print("=== NG-LINUX-018 ===")
    print("Prepared:", len(rows))
    print("Types:", dict(counts))

    if args.dry_run:
        print("DRY RUN — SQLite unchanged")
        return

    if not args.db.is_file():
        parser.error(f"Database not found: {args.db}")

    placeholders = ",".join("?" for _ in COLUMNS)
    names = ",".join(COLUMNS)
    sql = f"INSERT OR IGNORE INTO events ({names}) VALUES ({placeholders})"

    inserted = 0

    with sqlite3.connect(args.db, timeout=10) as conn:
        actual_columns = {
            row[1] for row in conn.execute("PRAGMA table_info(events)")
        }
        missing = set(COLUMNS) - actual_columns
        if missing:
            raise RuntimeError(f"Missing SQLite columns: {missing}")

        with conn:
            for row in rows:
                inserted += conn.execute(sql, row).rowcount

        print("Inserted:", inserted)
        print("Duplicates skipped:", len(rows) - inserted)
        print("Integrity:", conn.execute("PRAGMA quick_check").fetchone()[0])
        print("Database:", args.db)


if __name__ == "__main__":
    main()
