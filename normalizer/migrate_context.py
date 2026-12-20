import json
import os
import sqlite3
from datetime import datetime
from pathlib import Path
from context import extract_context

os.umask(0o077)

db_path = Path.home() / "nullguard/database/nullguard.db"
backup_path = db_path.with_name(
    "nullguard_backup_" +
    datetime.now().strftime("%Y%m%d_%H%M%S_%f") +
    ".db"
)

conn = sqlite3.connect(db_path)
backup = sqlite3.connect(backup_path)
conn.backup(backup)
backup.close()

print("=== NG-NORM-006: SECURITY CONTEXT MIGRATION ===")
print("Backup:", backup_path)

columns = {
    row[1] for row in conn.execute("PRAGMA table_info(events)")
}

updated = 0
errors = 0

with conn:
    for name in (
        "actor_username",
        "target_username",
        "actor_uid"
    ):
        if name not in columns:
            conn.execute(
                f"ALTER TABLE events ADD COLUMN {name} TEXT"
            )

    rows = conn.execute(
        "SELECT event_id, raw_json FROM events"
    ).fetchall()

    for event_id, raw in rows:
        try:
            event = json.loads(raw)
            actor, target, uid = extract_context(event)
        except (ValueError, TypeError, AttributeError):
            errors += 1
            continue

        conn.execute("""
            UPDATE events
            SET actor_username = ?,
                target_username = ?,
                actor_uid = ?
            WHERE event_id = ?
        """, (actor, target, uid, event_id))

        updated += 1

print("Records updated:", updated)
print("Errors:", errors)

for field in ("actor_username", "target_username", "actor_uid"):
    count = conn.execute(
        f"SELECT COUNT({field}) FROM events"
    ).fetchone()[0]
    print(f"{field}: {count}")

print("\n=== VALIDATION SAMPLES ===")

for rule_id in (5402, 5501, 5502, 100249):
    row = conn.execute("""
        SELECT rule_id, actor_username,
               target_username, actor_uid
        FROM events
        WHERE rule_id = ?
        LIMIT 1
    """, (rule_id,)).fetchone()

    print(row if row else f"Rule {rule_id}: NO SAMPLE")

print("\nTotal events:",
      conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

print("Database integrity:",
      conn.execute("PRAGMA integrity_check").fetchone()[0])

conn.close()
