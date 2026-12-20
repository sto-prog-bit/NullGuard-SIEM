#!/usr/bin/env python3
import hashlib
import json
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from context import extract_context

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = ROOT / "database" / "nullguard.db"
SCHEMA_PATH = ROOT / "database" / "schema.sql"

def as_dict(value):
    return value if isinstance(value, dict) else {}

def pick(obj, *keys):
    for key in keys:
        value = obj.get(key)
        if isinstance(value, (str, int)) and str(value).strip() not in ("", "-"):
            return str(value)
    return None

def to_int(value):
    try:
        return int(value)
    except (ValueError, TypeError):
        return None

def utc_timestamp(value):
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            return None
        return stamp.astimezone(timezone.utc).isoformat(timespec="milliseconds")
    except (TypeError, ValueError, AttributeError):
        return None

def normalize(event, raw):
    agent = as_dict(event.get("agent"))
    rule = as_dict(event.get("rule"))
    data = as_dict(event.get("data"))
    win = as_dict(data.get("win"))
    system = as_dict(win.get("system"))
    details = as_dict(win.get("eventdata")).copy()
    syscheck = as_dict(event.get("syscheck"))

    if isinstance(details.get("data"), list):
        for item in details["data"]:
            if isinstance(item, dict) and item.get("name"):
                details.setdefault(
                    item["name"],
                    item.get("value", item.get("#text"))
                )

    location = str(event.get("location") or "")
    decoder = str(as_dict(event.get("decoder")).get("name") or "")

    if syscheck:
        category = "FIM"
    elif win:
        category = "WINDOWS"
    elif (
        str(agent.get("id")) == "000"
        or any(x in location.lower() for x in ("journald", "syslog", "auth.log"))
        or any(x in decoder.lower() for x in ("sudo", "sshd"))
    ):
        category = "LINUX"
    else:
        category = "OTHER"

    mitre = as_dict(rule.get("mitre"))
    mitre_ids = mitre.get("id") or []
    if isinstance(mitre_ids, str):
        mitre_ids = [mitre_ids]
    elif not isinstance(mitre_ids, list):
        mitre_ids = []

    event_id = str(event.get("id") or hashlib.sha256(raw).hexdigest())

    username = (
        pick(details, "targetUserName", "TargetUserName",
             "subjectUserName", "SubjectUserName", "user", "userName")
        or pick(data, "dstuser", "srcuser", "user", "username")
    )

    actor_username, target_username, actor_uid = extract_context(event)

    source_ip = (
        pick(details, "ipAddress", "IpAddress", "sourceIp", "SourceIp")
        or pick(data, "srcip", "src_ip", "source_ip")
    )

    destination_ip = (
        pick(details, "destinationIp", "DestinationIp")
        or pick(data, "dstip", "dst_ip")
    )

    process = (
        pick(details, "image", "Image", "newProcessName", "processName")
        or pick(data, "command", "process")
    )

    object_path = (
        pick(syscheck, "path")
        or pick(details, "targetObject", "objectName", "fileName")
    )

    return (
        event_id,
        utc_timestamp(event.get("timestamp")),
        category,
        pick(agent, "id"),
        pick(agent, "name"),
        location,
        pick(system, "eventID"),
        to_int(rule.get("id")),
        to_int(rule.get("level")),
        pick(rule, "description"),
        username,
        actor_username,
        target_username,
        actor_uid,
        source_ip,
        destination_ip,
        process,
        object_path,
        pick(syscheck, "event"),
        json.dumps(mitre_ids, ensure_ascii=False),
        json.dumps(event, ensure_ascii=False)
    )

def main():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))

    insert_sql = """INSERT OR IGNORE INTO events (
        event_id, timestamp_utc, category, agent_id, hostname,
        location, event_code, rule_id, severity, description,
        username, actor_username, target_username, actor_uid,
        source_ip, destination_ip, process_name,
        object_path, action, mitre_ids, raw_json
    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"""

    counts = Counter()
    added = duplicates = invalid = 0

    with conn:
        for raw in sys.stdin.buffer:
            try:
                event = json.loads(raw.decode("utf-8", errors="replace"))
                if not isinstance(event, dict):
                    raise ValueError("Not an event object")
            except (json.JSONDecodeError, ValueError):
                invalid += 1
                continue

            row = normalize(event, raw)
            counts[row[2]] += 1

            cursor = conn.execute(insert_sql, row)
            if cursor.rowcount == 1:
                added += 1
            else:
                duplicates += 1

    total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    print("=== NG-NORM-002 ===")
    print("Parsed:", sum(counts.values()), dict(sorted(counts.items())))
    print("Inserted:", added)
    print("Duplicates skipped:", duplicates)
    print("Invalid JSON lines:", invalid)
    print("Total in SQLite:", total)
    print("Database:", DB_PATH)

    conn.close()

if __name__ == "__main__":
    main()
