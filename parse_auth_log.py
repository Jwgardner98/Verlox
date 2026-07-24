"""
parse_auth_log.py

Parses a Linux-style auth.log (sshd entries) into structured events
and stores them in the SQLite database.

Run: python parse_auth_log.py sample_auth.log
"""

import re
import sys
from datetime import datetime
from db import get_connection, init_db

# Matches lines like:
# Jul 24 03:10:02 web-srv-01 sshd[4821]: Failed password for root from 84.23.11.9 port 51223 ssh2
# Jul 24 09:15:32 web-srv-01 sshd[2233]: Accepted password for alice from 192.168.1.44 port 51884 ssh2
# Jul 24 14:05:09 web-srv-01 sshd[7710]: Failed password for invalid user test from 91.2.4.18 port 44210 ssh2

LINE_PATTERN = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+sshd\[(?P<pid>\d+)\]:\s+"
    r"(?P<status>Accepted|Failed)\s+password\s+for\s+"
    r"(?P<invalid>invalid user\s+)?(?P<user>\S+)\s+from\s+"
    r"(?P<ip>[\d.]+)\s+port\s+(?P<port>\d+)\s+ssh2$"
)

def parse_line(line, current_year):
    """Parse a single log line into a dict, or return None if it doesn't match."""
    match = LINE_PATTERN.match(line.strip())
    if not match:
        return None

    parts = match.groupdict()

    # Build a real timestamp. Syslog format has no year, so we assume current year.
    dt_str = f"{current_year} {parts['month']} {parts['day']} {parts['time']}"
    dt = datetime.strptime(dt_str, "%Y %b %d %H:%M:%S")

    if parts["status"] == "Accepted":
        event_type = "login_success"
    elif parts["invalid"]:
        event_type = "invalid_user"
    else:
        event_type = "login_fail"

    return {
        "source_type": "ssh",
        "timestamp": dt.isoformat(),
        "hostname": parts["hostname"],
        "pid": int(parts["pid"]),
        "event_type": event_type,
        "username": parts["user"],
        "source_ip": parts["ip"],
        "port": int(parts["port"]),
        "raw_line": line.strip(),
    }

def load_file(path):
    init_db()  # safe to call every time — CREATE TABLE IF NOT EXISTS
    conn = get_connection()
    cur = conn.cursor()

    current_year = datetime.now().year
    parsed_count = 0
    skipped_count = 0

    with open(path, "r") as f:
        for line in f:
            if not line.strip():
                continue
            event = parse_line(line, current_year)
            if event is None:
                skipped_count += 1
                continue

            cur.execute(
                """
                INSERT INTO events
                    (source_type, timestamp, hostname, pid, event_type, username, source_ip, port, raw_line)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["source_type"],
                    event["timestamp"],
                    event["hostname"],
                    event["pid"],
                    event["event_type"],
                    event["username"],
                    event["source_ip"],
                    event["port"],
                    event["raw_line"],
                ),
            )
            parsed_count += 1

    conn.commit()
    conn.close()

    print(f"Parsed {parsed_count} events, skipped {skipped_count} unrecognized lines.")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python parse_auth_log.py <path_to_log_file>")
        sys.exit(1)

    load_file(sys.argv[1])