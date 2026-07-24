"""
generate_logs.py

Generates a synthetic Linux-style auth.log file with realistic SSH
login activity, plus a few deliberately injected "attack" patterns
so you have known ground-truth to test your detection rules against.

Run: python generate_logs.py
Output: sample_auth.log
"""

import random
from datetime import datetime, timedelta
from faker import Faker

fake = Faker()

# --- Config ---
NUM_NORMAL_EVENTS = 300
OUTPUT_FILE = "sample_auth.log"
HOSTNAME = "web-srv-01"
START_TIME = datetime.now() - timedelta(days=1)

USERS = ["alice", "bob", "carol", "dave", "deploy", "svc-backup"]

def random_ip(private=True):
    if private:
        return f"192.168.1.{random.randint(2, 254)}"
    return fake.ipv4_public()

def fmt_syslog_time(dt):
    # Classic syslog format: "Jul 24 09:15:32"
    return dt.strftime("%b %d %H:%M:%S")

def sshd_line(dt, event, user, ip, pid):
    ts = fmt_syslog_time(dt)
    if event == "accepted":
        return f"{ts} {HOSTNAME} sshd[{pid}]: Accepted password for {user} from {ip} port {random.randint(30000,60000)} ssh2"
    elif event == "failed":
        return f"{ts} {HOSTNAME} sshd[{pid}]: Failed password for {user} from {ip} port {random.randint(30000,60000)} ssh2"
    elif event == "invalid_user":
        return f"{ts} {HOSTNAME} sshd[{pid}]: Failed password for invalid user {user} from {ip} port {random.randint(30000,60000)} ssh2"

def generate_normal_traffic(events, current_time):
    """Normal, boring login activity during business hours."""
    for _ in range(NUM_NORMAL_EVENTS):
        user = random.choice(USERS)
        ip = random_ip(private=True)
        pid = random.randint(1000, 9999)

        # Bias timestamps toward business hours (8am-7pm)
        hour_offset = random.choices(
            population=range(24),
            weights=[1,1,1,1,1,1,2,4,6,8,8,8,7,7,7,7,6,5,3,2,1,1,1,1],
        )[0]
        dt = current_time.replace(hour=hour_offset, minute=random.randint(0,59), second=random.randint(0,59))

        # Mostly successful logins, occasional single typo-fail
        event = "accepted" if random.random() > 0.1 else "failed"
        events.append((dt, sshd_line(dt, event, user, ip, pid)))

    return events

def inject_brute_force(events, current_time):
    """A clear brute-force burst: many failed logins from one IP in a short window."""
    attacker_ip = random_ip(private=False)
    target_user = random.choice(["root", "admin", "alice"])
    start = current_time.replace(hour=3, minute=10, second=0)  # off-hours

    for i in range(25):
        dt = start + timedelta(seconds=i * random.randint(2, 6))
        pid = random.randint(1000, 9999)
        events.append((dt, sshd_line(dt, "failed", target_user, attacker_ip, pid)))

    # Attacker eventually succeeds — this is the "so what" of the attack
    dt = start + timedelta(seconds=25 * 5 + 10)
    events.append((dt, sshd_line(dt, "accepted", target_user, attacker_ip, random.randint(1000,9999))))

    return events

def inject_off_hours_login(events, current_time):
    """A single successful login at an unusual hour — subtler than brute force."""
    user = random.choice(USERS)
    ip = random_ip(private=True)
    dt = current_time.replace(hour=2, minute=47, second=0)
    events.append((dt, sshd_line(dt, "accepted", user, ip, random.randint(1000,9999))))
    return events

def inject_invalid_user_scan(events, current_time):
    """Scanner probing for common usernames that don't exist — classic recon pattern."""
    attacker_ip = random_ip(private=False)
    fake_users = ["test", "guest", "oracle", "postgres", "ubuntu", "administrator", "pi"]
    start = current_time.replace(hour=14, minute=5, second=0)

    for i, user in enumerate(fake_users):
        dt = start + timedelta(seconds=i * 3)
        pid = random.randint(1000, 9999)
        events.append((dt, sshd_line(dt, "invalid_user", user, attacker_ip, pid)))

    return events

def main():
    events = []
    events = generate_normal_traffic(events, START_TIME)
    events = inject_brute_force(events, START_TIME)
    events = inject_off_hours_login(events, START_TIME)
    events = inject_invalid_user_scan(events, START_TIME)

    # Sort chronologically, like a real log file
    events.sort(key=lambda x: x[0])

    with open(OUTPUT_FILE, "w") as f:
        for _, line in events:
            f.write(line + "\n")

    print(f"Generated {len(events)} log lines -> {OUTPUT_FILE}")
    print("Injected attack patterns:")
    print("  1. Brute-force burst (~03:10, 25 failed logins + 1 success)")
    print("  2. Off-hours login (~02:47, single success)")
    print("  3. Invalid-user recon scan (~14:05, 7 nonexistent usernames)")

if __name__ == "__main__":
    main()