import sqlite3
import time
import csv
import uuid
import random
import statistics
from pathlib import Path
from datetime import datetime, timezone

base = Path.home() / "nullguard"
lab = Path.home() / "nullguard-fim-lab"
db = base / "database/nullguard.db"

run = uuid.uuid4().hex[:8]
prefix = f"NG_DASH_LAT_009_{run}_"
output = base / "evaluation" / f"NG-EVAL-009-{run}.csv"

conn = sqlite3.connect(
    db.as_uri() + "?mode=ro", uri=True
)

print("=== NG-EVAL-009 DASHBOARD LATENCY ===")
print("Set Object path contains to:", prefix)
input("When Dashboard shows 0 matching records, press Enter: ")

results = []
dashboard = []

with output.open("x", newline="") as f:
    writer = csv.writer(f)
    writer.writerow([
        "test_id", "file", "event_id",
        "generated_utc", "ingested_utc",
        "observed_utc",
        "end_to_end_ms",
        "database_to_dashboard_ms",
        "result"
    ])

    for i in range(1, 11):
        time.sleep(random.uniform(1, 8))
        path = lab / f"{prefix}{i:02d}.txt"

        print(f"\nTEST {i}/10: {path.name}", flush=True)

        generated = datetime.now(timezone.utc)
        start = time.monotonic()

        with path.open("x") as test:
            test.write("NullGuard dashboard latency test\n")

        answer = input(
            f"When file {i:02d} appears, "
            "press Enter (or type skip): "
        )

        observed = datetime.now(timezone.utc)
        elapsed = (time.monotonic() - start) * 1000

        row = conn.execute("""
            SELECT event_id, ingested_at_utc
            FROM events
            WHERE object_path = ?
              AND rule_id = 554
            ORDER BY ingested_at_utc
            LIMIT 1
        """, (str(path),)).fetchone()

        if row and not answer.strip():
            ingested = datetime.fromisoformat(
                row[1].replace("Z", "+00:00")
            )

            delay = (
                observed - ingested
            ).total_seconds() * 1000

            if delay >= 0:
                results.append(elapsed)
                dashboard.append(delay)

                writer.writerow([
                    i, str(path), row[0],
                    generated.isoformat(), row[1],
                    observed.isoformat(),
                    round(elapsed, 2),
                    round(delay, 2), "PASS"
                ])

                print(f"End-to-end: {elapsed:.2f} ms")
                print(f"Database-to-dashboard: {delay:.2f} ms")
                f.flush()
                continue

        writer.writerow([
            i, str(path), row[0] if row else "",
            generated.isoformat(),
            row[1] if row else "",
            observed.isoformat(), "", "", "INVALID"
        ])
        f.flush()

conn.close()

print("\n=== NG-EVAL-009 RESULTS ===")
print(f"Valid measurements: {len(results)}/10")

for name, values in [
    ("End-to-end", results),
    ("Database-to-dashboard", dashboard)
]:
    if values:
        print(f"\n{name}")
        print(f"Minimum: {min(values):.2f} ms")
        print(f"Maximum: {max(values):.2f} ms")
        print(f"Average: {statistics.mean(values):.2f} ms")
        print(f"Median: {statistics.median(values):.2f} ms")

print("\nCSV:", output)
