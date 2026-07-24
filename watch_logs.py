"""
watch_logs.py

Watches sample_auth.log for new lines being appended, parses them,
inserts them into the database, and re-runs the rule engine —
so the dashboard updates automatically as new log activity arrives.

Run: python watch_logs.py
Leave this running in its own terminal. Ctrl+C to stop.
"""

import time
from datetime import datetime
from db import get_connection, init_db
from parse_auth_log import parse_line
from detect_rules import detect_brute_force, detect_off_hours_login, detect_invalid_user_scan

LOG_FILE = "sample_auth.log"
POLL_INTERVAL_SEC = 2


def process_new_lines(lines):
    """Parse and insert new lines, then re-run detection rules."""
    if not lines:
        return

    init_db()
    conn = get_connection()
    cur = conn.cursor()

    current_year = datetime.now().year
    inserted = 0

    for line in lines:
        event = parse_line(line, current_year)
        if event is None:
            continue

        cur.execute(
            """
            INSERT INTO events
                (source_type, timestamp, hostname, pid, event_type, username, source_ip, port, raw_line)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event["source_type"], event["timestamp"], event["hostname"], event["pid"],
                event["event_type"], event["username"], event["source_ip"], event["port"], event["raw_line"],
            ),
        )
        inserted += 1

    conn.commit()

    # Re-run all detection rules against the full event set.
    # (Simple approach for now — clears and regenerates all alerts each time.
    #  Fine at this data volume; a future version could detect incrementally.)
    conn.execute("DELETE FROM alerts")
    new_alerts = 0
    new_alerts += detect_brute_force(conn)
    new_alerts += detect_off_hours_login(conn)
    new_alerts += detect_invalid_user_scan(conn)
    conn.commit()
    conn.close()

    print(f"[{datetime.now().strftime('%H:%M:%S')}] +{inserted} new event(s) -> {new_alerts} alert(s) total")


def watch(path):
    print(f"Watching {path} for new activity... (Ctrl+C to stop)")

    with open(path, "r") as f:
        # Jump to the end of the file — we only care about NEW lines from here on
        f.seek(0, 2)

        while True:
            line = f.readline()
            if line:
                process_new_lines([line])
            else:
                time.sleep(POLL_INTERVAL_SEC)


if __name__ == "__main__":
    try:
        watch(LOG_FILE)
    except KeyboardInterrupt:
        print("\nStopped watching.")