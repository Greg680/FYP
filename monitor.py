"""
Core of the prototype, Uses: Zeek log -> per-device features -> anomaly detection.
use: python monitor.py train, this learns the regular behaviour and sets the baseline.
Use: python monitor.py train iforest, this is an alternative to the previous but uses Isolation forest instead.

Pipeline used:
1. ingest(): reads conn.log from zeek and stores lan connections in SQLite 
2. windows(): summary of each devices traffic split into 30 second windows.
3. train(): fit the anomaly detector on normal windows (with either detector)
4. detect(): scores recent windows and saves an alert for any that look abnormal
"""
import ipaddress
import sqlite3
import sys
import time
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ZEEK_LOG = "/var/log/fyp-zeek/conn.log"
DB_FILE = "netsec.db"
MODEL_FILE = "model.joblib"
LAN = ipaddress.ip_network("10.10.10.0/24")
GATEWAY = "10.10.10.1"
WINDOW = 30 # seconds per window
MIN_CONNS = 3 # windows with fewer connections are too sparse to judge (may change?)
DETECTOR = "lof" # change to iforest or lof for different detctors.
THRESHOLD_MARGIN = {"lof": 1.5, "iforest": 1.0} # alert threshold is set: 99th percentile of normal scores x this safety margin.
FAILED = {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"} # Zeek connection states "no proper connection". (rejected or not anwsered)

def db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS connections (
            uid TEXT PRIMARY KEY, ts REAL, device TEXT, dst TEXT, port INTEGER,
            bytes_out INTEGER, bytes_in INTEGER, failed INTEGER);
        CREATE TABLE IF NOT EXISTS alerts (
            device TEXT, win INTEGER, score REAL, reason TEXT,
            PRIMARY KEY (device, win));""")
    return conn

def ingest(conn, log_path=ZEEK_LOG):
    """Store every connection started by a LAN device. Zeek gives each one a unique id, so re-reading the file never creates duplicates."""
    fields, rows = None, []
    try:
        lines = open(log_path).read().splitlines()
    except FileNotFoundError:
        return 0
    for line in lines:
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            continue
        if line.startswith("#") or not fields:
            continue
        rec = dict(zip(fields, line.split("\t")))
        src = rec.get("id.orig_h", "")
        try:
            if ipaddress.ip_address(src) not in LAN or src == GATEWAY:
                continue
        except ValueError:
            continue
        num = lambda k: int(rec[k]) if rec.get(k, "-").isdigit() else 0
        rows.append((rec["uid"], float(rec["ts"]), src, rec["id.resp_h"],
                     num("id.resp_p"), num("orig_bytes"), num("resp_bytes"),
                     int(rec.get("conn_state") in FAILED)))
    conn.executemany("INSERT OR IGNORE INTO connections VALUES (?,?,?,?,?,?,?,?)", rows)
    conn.commit()
    return len(rows)

def windows(conn, since=0):
    """One row per device per 30s window with the behaviour features."""
    return conn.execute(f"""
        SELECT device, CAST(ts / {WINDOW} AS INTEGER) * {WINDOW} AS win,
               COUNT(*) AS conns, COUNT(DISTINCT dst) AS hosts,
               COUNT(DISTINCT port) AS ports, SUM(bytes_out) AS bytes_out,
               SUM(bytes_in) AS bytes_in, AVG(failed) AS failed
        FROM connections WHERE ts >= ? GROUP BY device, win
        HAVING conns >= {MIN_CONNS} ORDER BY win""", (since,)).fetchall()

def features(w):
    # counts and bytes across orders of magnitude, meaning they are log-scaled.
    return [np.log1p(w["conns"]), np.log1p(w["hosts"]), np.log1p(w["ports"]),
            np.log1p(w["bytes_out"]), np.log1p(w["bytes_in"]), w["failed"]]

def fit_detector(X, kind=DETECTOR):
    """Fit a detector on normal feature rows. Returns (model, threshold and score). Scores are flipped so that for both detectors HIGHER = MORE UNUSUAL."""
    if kind == "iforest":
        model = IsolationForest(n_estimators=200, random_state=42).fit(X)
        normal_scores = -model.score_samples(X)
    else:
        # put all features on the same scale before LOF because LOF measures distances.
        model = make_pipeline(StandardScaler(),
                              LocalOutlierFactor(n_neighbors=10, novelty=True)).fit(X)
        normal_scores = -model[-1].negative_outlier_factor_
    threshold = float(np.percentile(normal_scores, 99) * THRESHOLD_MARGIN[kind])
    return model, threshold, normal_scores

def train(conn, kind=DETECTOR):
    """Fit the detector on the completed windows recorded so far (assumed normal, may change?)."""
    rows = [w for w in windows(conn) if w["win"] + WINDOW < time.time()]
    if len(rows) < 15:
        sys.exit(f"Only {len(rows)} windows of normal traffic; need 15. Wait longer.")
    model, threshold, normal = fit_detector(np.array([features(w) for w in rows]), kind)
    joblib.dump({"model": model, "threshold": threshold, "windows": len(rows),
                 "kind": kind}, MODEL_FILE)
    print(f"{kind}: trained on {len(rows)} windows. Normal scores {normal.min():.2f}"
          f"-{normal.max():.2f}, alert threshold {threshold:.2f}")

def detect(conn, bundle, minutes=10): # May changes
    """Score the last few minutes of windows and store alerts for anomalies. Returns the scored windows, newest is last."""
    recent = windows(conn, since=time.time() - minutes * 60)
    if not bundle or not recent:
        return []
    scores = -bundle["model"].score_samples(np.array([features(w) for w in recent]))
    results = []
    for w, s in zip(recent, scores):
        anomaly = s > bundle["threshold"]
        if anomaly:
            reason = f"{w['conns']} connections, {w['ports']} ports, {w['failed']:.0%} failed"
            conn.execute("INSERT OR REPLACE INTO alerts VALUES (?,?,?,?)",
                         (w["device"], w["win"], float(s), reason))
        results.append({**dict(w), "score": float(s), "anomaly": bool(anomaly)})
    conn.commit()
    return results

if __name__ == "__main__":
    if sys.argv[1:2] == ["train"]:
        c = db()
        ingest(c)
        train(c, sys.argv[2] if len(sys.argv) > 2 else DETECTOR)
    else:
        print(__doc__)
