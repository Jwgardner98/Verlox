# Verlox

A lightweight log analysis and threat detection tool. Verlox ingests SSH
authentication logs, parses them into structured events, applies a tiered
rule engine to flag suspicious activity, and surfaces alerts on a live,
auto-refreshing dashboard.

Built as a hands-on project to learn core blue-team fundamentals: log
parsing, detection logic, alert severity tiering, and reducing false
positives — all without touching infrastructure you don't own.

## Features

- **Synthetic log generation** — realistic SSH auth logs with injected
  attack patterns for safe testing (no real/sensitive data required)
- **Structured parsing** — regex-based extraction of timestamps, IPs,
  usernames, and event types from raw log lines
- **Tiered detection rules**
  - Brute-force detection (repeated failed logins from one IP in a short window)
  - Invalid-user recon scan detection (multiple nonexistent usernames probed from one IP)
  - Off-hours login detection (low-severity, since a single off-hours login is weak signal alone)
- **Real-time ingestion** — watches the log file for new activity and
  processes it automatically, no manual re-run required
- **Live dashboard** — auto-refreshing web UI (FastAPI) showing event/alert
  counts and a color-coded, severity-sorted alert table

## Architecture

```
generate_logs.py   → synthetic log generator (dev/testing only)
db.py              → SQLite schema (events, alerts tables)
parse_auth_log.py  → batch log parser
detect_rules.py    → detection rule engine
watch_logs.py      → real-time log watcher (auto-ingests new lines)
app.py             → FastAPI dashboard + JSON API
query_alerts.py    → CLI tool to inspect alerts without a DB client
```

```
Raw log file → Parser → SQLite (events) → Rule Engine → SQLite (alerts) → Dashboard
```

## Setup

```bash
git clone <this-repo-url>
cd verlox
python -m venv venv
source venv/Scripts/activate   # Windows (Git Bash)
# source venv/bin/activate     # macOS/Linux
pip install -r requirements.txt
```

## Usage

**1. Generate sample data** (or point the parser at your own auth.log):
```bash
python generate_logs.py
```

**2. Parse logs and run detection once:**
```bash
python parse_auth_log.py sample_auth.log
python detect_rules.py
python query_alerts.py
```

**3. Run the live dashboard:**
```bash
uvicorn app:app --reload
```
Open http://127.0.0.1:8000

**4. Watch for new activity in real time** (run in a separate terminal):
```bash
python watch_logs.py
```

## Detection logic notes

- Off-hours alerts are intentionally **low severity** — a single unusual
  login time is weak evidence on its own. Severity tiering (rather than a
  single alert level) reflects how real security teams triage: strong
  signals (brute force) get high priority, weak signals get logged but
  don't demand immediate attention.
- Detection thresholds (window sizes, failure counts) are configurable at
  the top of `detect_rules.py`.

## Possible future additions

- Additional log source support (web server access logs, firewall logs)
- Persistent/incremental alerting instead of full re-evaluation on each run
- Email or webhook notifications for high-severity alerts
- Per-entity behavioral baselining (if working with real, longer-running data)

## Disclaimer

This tool is intended for analyzing logs you own or have explicit permission
to access. It performs no scanning or probing of external systems.