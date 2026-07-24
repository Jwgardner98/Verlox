"""
detect_rules.py

Scans the events table for suspicious patterns and writes matches
into the alerts table.

Run: python detect_rules.py
"""

from datetime import datetime, timedelta
from collections import defaultdict
from db import get_connection

# --- Rule thresholds (tweak these as you learn what's "normal" for your data) ---
BRUTE_FORCE_THRESHOLD = 5       # failed logins...
BRUTE_FORCE_WINDOW_MIN = 5      # ...within this many minutes
OFF_HOURS_START = 1             # 1am
OFF_HOURS_END = 4               # 4am — narrower core "nobody should be awake" window
INVALID_USER_SCAN_THRESHOLD = 4  # distinct invalid usernames from one IP...
INVALID_USER_SCAN_WINDOW_MIN = 5 # ...within this many minutes


def clear_alerts(conn):
    """Wipe existing alerts so re-running this script doesn't duplicate them."""
    conn.execute("DELETE FROM alerts")
    conn.commit()


def write_alert(conn, rule, timestamp, severity, details, event_ids):
    conn.execute(
        """
        INSERT INTO alerts (rule_triggered, timestamp, severity, details, related_event_ids)
        VALUES (?, ?, ?, ?, ?)
        """,
        (rule, timestamp, severity, details, ",".join(str(i) for i in event_ids)),
    )


def detect_brute_force(conn):
    """Flag IPs with N+ failed logins within a short rolling window."""
    cur = conn.execute(
        """
        SELECT id, timestamp, source_ip, username
        FROM events
        WHERE event_type = 'login_fail'
        ORDER BY source_ip, timestamp
        """
    )
    rows = cur.fetchall()

    by_ip = defaultdict(list)
    for row in rows:
        by_ip[row["source_ip"]].append(row)

    alerts_written = 0
    for ip, events in by_ip.items():
        window = []
        for event in events:
            ts = datetime.fromisoformat(event["timestamp"])
            window.append((ts, event))
            # Drop events that fall outside the rolling window
            window = [(t, e) for (t, e) in window if ts - t <= timedelta(minutes=BRUTE_FORCE_WINDOW_MIN)]

            if len(window) >= BRUTE_FORCE_THRESHOLD:
                event_ids = [e["id"] for (_, e) in window]
                write_alert(
                    conn,
                    rule="brute_force",
                    timestamp=ts.isoformat(),
                    severity="high",
                    details=f"{len(window)} failed logins from {ip} within {BRUTE_FORCE_WINDOW_MIN} min (target user: {event['username']})",
                    event_ids=event_ids,
                )
                alerts_written += 1
                window = []  # reset so we don't re-alert on every subsequent event in the same burst
                break  # one alert per IP is enough for this simple version

    return alerts_written


def detect_off_hours_login(conn):
    """Flag successful logins that happen during off-hours."""
    cur = conn.execute(
        """
        SELECT id, timestamp, source_ip, username
        FROM events
        WHERE event_type = 'login_success'
        """
    )
    rows = cur.fetchall()

    alerts_written = 0
    for row in rows:
        ts = datetime.fromisoformat(row["timestamp"])
        if OFF_HOURS_START <= ts.hour < OFF_HOURS_END:
            write_alert(
                conn,
                rule="off_hours_login",
                timestamp=row["timestamp"],
                severity="low",
                details=f"Successful login for {row['username']} from {row['source_ip']} at {ts.strftime('%H:%M')} (outside normal hours — weak signal alone, worth correlating with other activity)",
                event_ids=[row["id"]],
            )
            alerts_written += 1

    return alerts_written


def detect_invalid_user_scan(conn):
    """Flag IPs probing multiple nonexistent usernames in a short window — recon behavior."""
    cur = conn.execute(
        """
        SELECT id, timestamp, source_ip, username
        FROM events
        WHERE event_type = 'invalid_user'
        ORDER BY source_ip, timestamp
        """
    )
    rows = cur.fetchall()

    by_ip = defaultdict(list)
    for row in rows:
        by_ip[row["source_ip"]].append(row)

    alerts_written = 0
    for ip, events in by_ip.items():
        window = []
        for event in events:
            ts = datetime.fromisoformat(event["timestamp"])
            window.append((ts, event))
            window = [(t, e) for (t, e) in window if ts - t <= timedelta(minutes=INVALID_USER_SCAN_WINDOW_MIN)]

            distinct_users = {e["username"] for (_, e) in window}
            if len(distinct_users) >= INVALID_USER_SCAN_THRESHOLD:
                event_ids = [e["id"] for (_, e) in window]
                write_alert(
                    conn,
                    rule="invalid_user_scan",
                    timestamp=ts.isoformat(),
                    severity="medium",
                    details=f"{len(distinct_users)} distinct invalid usernames tried from {ip} within {INVALID_USER_SCAN_WINDOW_MIN} min",
                    event_ids=event_ids,
                )
                alerts_written += 1
                window = []
                break

    return alerts_written


def main():
    conn = get_connection()
    clear_alerts(conn)

    total = 0
    total += detect_brute_force(conn)
    total += detect_off_hours_login(conn)
    total += detect_invalid_user_scan(conn)

    conn.commit()
    conn.close()

    print(f"Rule engine complete. {total} alert(s) generated.")


if __name__ == "__main__":
    main()