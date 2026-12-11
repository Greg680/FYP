"""
Minimal dashboard for development. Each page load reads new traffic, it scores it then shows the latest state of each device plus any recent alerts.
to show use: uvicorn dashboard:app --host 0.0.0.0 --port 8000
"""
import os
import time
import joblib
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
import monitor

app = FastAPI(title="AI-Assisted Network Monitor")

@app.get("/", response_class=HTMLResponse)
def home():
    conn = monitor.db()
    monitor.ingest(conn)
    bundle = joblib.load(monitor.MODEL_FILE) if os.path.exists(monitor.MODEL_FILE) else None
    scored = monitor.detect(conn, bundle)
    latest = {w["device"]: w for w in scored} # newest window per device
    alerts = conn.execute("SELECT * FROM alerts ORDER BY win DESC LIMIT 5").fetchall()

    status = (f"{bundle.get('kind', 'lof').upper()} model trained on {bundle['windows']} normal windows · alert when score "
              f"&gt; {bundle['threshold']:.2f}" if bundle
              else "Model not trained yet: collecting normal traffic")
    devices = "".join(
        f"<tr class={'bad' if w['anomaly'] else 'ok'}><td>{d}</td><td>{w['conns']}</td>"
        f"<td>{w['ports']}</td><td>{w['failed']:.0%}</td><td>{w['score']:.2f}</td>"
        f"<td>{'ANOMALY' if w['anomaly'] else 'normal'}</td></tr>"
        for d, w in latest.items()) or "<tr><td colspan=6>No scored traffic yet</td></tr>"
    alert_rows = "".join(
        f"<tr><td>{time.strftime('%H:%M:%S', time.localtime(a['win']))}</td>"
        f"<td>{a['device']}</td><td>{a['score']:.2f}</td><td>{a['reason']}</td></tr>"
        for a in alerts) or "<tr><td colspan=4>No alerts</td></tr>"

    return f"""<!DOCTYPE html><html><head><meta charset=utf-8>
    <meta http-equiv=refresh content=3><title>Network Monitor</title><style>
    body{{font-family:sans-serif;margin:2rem}} table{{border-collapse:collapse;width:100%}}
    td,th{{padding:.5rem;border-bottom:1px solid #ddd;text-align:left}}
    tr.ok td:last-child{{color:#11652f;font-weight:bold}}
    tr.bad td{{background:#fde2e2}} tr.bad td:last-child{{color:#9b1c1c;font-weight:bold}}
    </style></head><body>
    <h1>AI-Assisted Network Monitor</h1><p>{status}</p>
    <table><tr><th>Device</th><th>Connections</th><th>Ports</th><th>Failed</th>
    <th>Score</th><th>Status</th></tr>{devices}</table>
    <h2>Recent alerts</h2><table><tr><th>Time</th><th>Device</th><th>Score</th>
    <th>Reason</th></tr>{alert_rows}</table></body></html>"""
