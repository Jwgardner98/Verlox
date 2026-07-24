"""
query_alerts.py

Quick helper to inspect the alerts table without needing the sqlite3
command-line tool installed.

Run: python query_alerts.py
"""

from db import get_connection

def main():
    conn = get_connection()

    print("=== Alert counts by rule ===")
    cur = conn.execute(
        "SELECT rule_triggered, COUNT(*) as count FROM alerts GROUP BY rule_triggered"
    )
    for row in cur.fetchall():
        print(f"  {row['rule_triggered']}: {row['count']}")

    print("\n=== All alerts ===")
    cur = conn.execute(
        "SELECT rule_triggered, severity, timestamp, details FROM alerts ORDER BY timestamp"
    )
    for row in cur.fetchall():
        print(f"[{row['severity'].upper():6}] {row['rule_triggered']:20} {row['timestamp']}  {row['details']}")

    conn.close()

if __name__ == "__main__":
    main()