"""NullGuard: persistent Windows detection decisions."""

import hashlib
import json
from datetime import datetime, timezone

from live import INSERT_SQL, COLUMNS

ID_INDEX = COLUMNS.index("event_id")

SCHEMA = """
CREATE TABLE IF NOT EXISTS windows_detection_decisions (
    source_event_id TEXT NOT NULL,
    detector TEXT NOT NULL
        CHECK(detector IN ('network', 'upload')),
    decision TEXT NOT NULL
        CHECK(decision IN ('alert', 'suppressed', 'legacy')),
    rule_id INTEGER,
    evaluated_at_utc TEXT NOT NULL,
    PRIMARY KEY (source_event_id, detector)
);

CREATE TABLE IF NOT EXISTS windows_detection_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def parse_time(value):
    dt = datetime.fromisoformat(
        str(value).replace("Z", "+00:00")
    )
    if dt.tzinfo is None:
        raise ValueError("Missing timezone")
    return dt.astimezone(timezone.utc)


def initialize(conn, cutoff):
    cutoff = parse_time(cutoff).isoformat()

    conn.executescript(SCHEMA)

    with conn:
        conn.execute("""
            INSERT OR IGNORE INTO windows_detection_metadata
            (key, value) VALUES ('cutover_utc', ?)
        """, (cutoff,))


def require_ready(conn):
    row = conn.execute("""
        SELECT value FROM windows_detection_metadata
        WHERE key = 'cutover_utc'
    """).fetchone()

    if row is None:
        raise RuntimeError("Decision store not initialized")

    return parse_time(row[0])


def source_identity(event):
    agent = str(event["agent"]["id"])
    source_id = str(event["id"])
    timestamp = str(event["timestamp"])

    if not agent or not source_id or not timestamp:
        raise ValueError("Missing source identity")

    identity = json.dumps(
        [agent, source_id, timestamp],
        separators=(",", ":")
    )

    return hashlib.sha256(
        identity.encode("utf-8")
    ).hexdigest()


def evaluate_once(conn, detector, event, classifier, make_row):
    if detector not in ("network", "upload"):
        raise ValueError("Unknown detector")

    source_id = source_identity(event)
    event_timestamp = parse_time(event["timestamp"])

    with conn:
        conn.execute("BEGIN IMMEDIATE")

        previous = conn.execute("""
            SELECT decision, rule_id
            FROM windows_detection_decisions
            WHERE source_event_id = ? AND detector = ?
        """, (source_id, detector)).fetchone()

        if previous is not None:
            return "replay"

        cutoff = require_ready(conn)
        rule_id = None

        if event_timestamp <= cutoff:
            decision = "legacy"

        else:
            detection = classifier()

            if detection is None:
                decision = "suppressed"

            else:
                decision = "alert"
                rule_id = int(detection["rule_id"])

                values = list(make_row(detection))

                values[ID_INDEX] = (
                    f"NG-WIN-{detector}-{source_id}"
                )

                result = conn.execute(
                    INSERT_SQL, values
                )

                if result.rowcount != 1:
                    raise RuntimeError(
                        "Unexpected alert identity collision"
                    )

        conn.execute("""
            INSERT INTO windows_detection_decisions
            (source_event_id, detector, decision,
             rule_id, evaluated_at_utc)
            VALUES (?, ?, ?, ?, ?)
        """, (
            source_id,
            detector,
            decision,
            rule_id,
            utc_now()
        ))

    return decision


def valid_sysmon_event(event):
    try:
        if not isinstance(event, dict):
            return False

        agent = event["agent"]["id"]
        source_id = event["id"]

        for value in (agent, source_id):
            if type(value) not in (str, int):
                return False
            if not str(value).strip():
                return False

        parse_time(event["timestamp"])

        win = event["data"]["win"]
        system = win["system"]
        data = win["eventdata"]

        if not isinstance(system, dict):
            return False

        if not isinstance(data, dict):
            return False

        if not isinstance(data.get("image", ""), str):
            return False

        return (
            system.get("providerName")
            == "Microsoft-Windows-Sysmon"
            and str(system.get("eventID")) in ("1", "3")
        )

    except (KeyError, TypeError, ValueError):
        return False
