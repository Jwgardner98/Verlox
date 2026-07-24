"""
db.py

Sets up the SQLite database and provides a simple connection helper.
Run this once (or just import get_connection) before using parse_auth_log.py.
"""

import sqlite3

DB_FILE = "verlox.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_type TEXT NOT NULL,       -- e.g. 'ssh'
    timestamp TEXT NOT NULL,          -- ISO 8601 string
    hostname TEXT,
    pid INTEGER,
    event_type TEXT NOT NULL,         -- 'login_success' | 'login_fail' | 'invalid_user'
    username TEXT,
    source_ip TEXT,
    port INTEGER,
    raw_line TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_triggered TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    severity TEXT NOT NULL,           -- 'low' | 'medium' | 'high'
    details TEXT,
    related_event_ids TEXT            -- comma-separated event ids
);

CREATE INDEX IF NOT EXISTS idx_events_ip ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
"""

def get_connection():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    conn.executescript(SCHEMA)
    conn.commit()
    conn.close()
    print(f"Database initialized -> {DB_FILE}")

if __name__ == "__main__":
    init_db()