CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    timestamp_utc TEXT,
    category TEXT NOT NULL,
    agent_id TEXT,
    hostname TEXT,
    location TEXT,
    event_code TEXT,
    rule_id INTEGER,
    severity INTEGER,
    description TEXT,
    username TEXT,
    actor_username TEXT,
    target_username TEXT,
    actor_uid TEXT,
    source_ip TEXT,
    destination_ip TEXT,
    process_name TEXT,
    object_path TEXT,
    action TEXT,
    mitre_ids TEXT NOT NULL DEFAULT '[]',
    raw_json TEXT NOT NULL,
    ingested_at_utc TEXT NOT NULL DEFAULT
        (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE INDEX IF NOT EXISTS idx_events_time
    ON events(timestamp_utc);

CREATE INDEX IF NOT EXISTS idx_events_category
    ON events(category);

CREATE INDEX IF NOT EXISTS idx_events_rule
    ON events(rule_id);

CREATE INDEX IF NOT EXISTS idx_events_host_time
    ON events(hostname, timestamp_utc);
