"""
app.py

Simple web dashboard for viewing Verlox alerts and events.
Auto-refreshes every 5 seconds by polling /api/alerts.

Run: uvicorn app:app --reload
Then open: http://127.0.0.1:8000
"""

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from db import get_connection

app = FastAPI(title="Verlox")

SEVERITY_COLORS = {
    "high": "#dc2626",
    "medium": "#d97706",
    "low": "#65a30d",
}

def fetch_data():
    conn = get_connection()
    alerts = conn.execute(
        "SELECT * FROM alerts ORDER BY severity = 'high' DESC, severity = 'medium' DESC, timestamp DESC"
    ).fetchall()
    event_count = conn.execute("SELECT COUNT(*) as c FROM events").fetchone()["c"]
    conn.close()
    return alerts, event_count


@app.get("/api/alerts")
def api_alerts():
    """Returns alerts + counts as JSON, for the dashboard to poll."""
    alerts, event_count = fetch_data()
    return JSONResponse({
        "event_count": event_count,
        "alert_count": len(alerts),
        "alerts": [dict(a) for a in alerts],
    })


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Verlox Dashboard</title>
        <style>
            body { font-family: -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 40px; }
            h1 { color: #f8fafc; }
            .stats { display: flex; gap: 20px; margin: 24px 0; align-items: center; }
            .stat-box { background: #1e293b; padding: 16px 24px; border-radius: 8px; }
            .stat-box .num { font-size: 28px; font-weight: 700; color: #f8fafc; }
            .stat-box .label { font-size: 13px; color: #94a3b8; }
            .live-dot { width: 8px; height: 8px; border-radius: 50%; background: #22c55e; display: inline-block; margin-right: 6px; animation: pulse 2s infinite; }
            @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.3; } }
            .live-label { font-size: 13px; color: #94a3b8; }
            table { width: 100%; border-collapse: collapse; margin-top: 20px; }
            th { text-align: left; padding: 10px; border-bottom: 2px solid #334155; color: #94a3b8; font-size: 13px; text-transform: uppercase; }
            td { padding: 10px; border-bottom: 1px solid #1e293b; font-size: 14px; }
            tr:hover { background: #1e293b; }
            .badge { padding: 2px 8px; border-radius: 4px; font-size: 12px; font-weight: 600; color: white; }
        </style>
    </head>
    <body>
        <h1>🛡️ Verlox Dashboard</h1>
        <div class="stats">
            <div class="stat-box"><div class="num" id="event-count">-</div><div class="label">Total Events</div></div>
            <div class="stat-box"><div class="num" id="alert-count">-</div><div class="label">Alerts</div></div>
            <div><span class="live-dot"></span><span class="live-label">Live — updates every 5s</span></div>
        </div>
        <table>
            <thead>
                <tr><th>Severity</th><th>Rule</th><th>Timestamp</th><th>Details</th></tr>
            </thead>
            <tbody id="alert-rows"></tbody>
        </table>

        <script>
            const SEVERITY_COLORS = { high: "#dc2626", medium: "#d97706", low: "#65a30d" };

            async function refreshData() {
                try {
                    const res = await fetch("/api/alerts");
                    const data = await res.json();

                    document.getElementById("event-count").textContent = data.event_count;
                    document.getElementById("alert-count").textContent = data.alert_count;

                    const tbody = document.getElementById("alert-rows");
                    tbody.innerHTML = data.alerts.map(a => {
                        const color = SEVERITY_COLORS[a.severity] || "#666";
                        return `<tr>
                            <td><span class="badge" style="background:${color}">${a.severity.toUpperCase()}</span></td>
                            <td>${a.rule_triggered}</td>
                            <td>${a.timestamp}</td>
                            <td>${a.details}</td>
                        </tr>`;
                    }).join("");
                } catch (err) {
                    console.error("Failed to refresh dashboard:", err);
                }
            }

            refreshData();
            setInterval(refreshData, 5000);
        </script>
    </body>
    </html>
    """