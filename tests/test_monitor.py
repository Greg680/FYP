"""runs with: python -m pytest -q"""
import os
import random
import sys
import time
import joblib
import pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
sys.path.insert(0, os.path.dirname(__file__))
import monitor
import sample_traffic as sample

@pytest.fixture
def conn(tmp_path, monkeypatch):
    random.seed(1)
    monkeypatch.chdir(tmp_path) # database and model go in a temp folder
    return monitor.db()

def write(path, lines):
    path.write_text(sample.HEADER + "".join(lines))

def test_only_lan_clients_stored_and_no_duplicates(conn, tmp_path):
    log = tmp_path / "conn.log"
    lines = sample.normal(time.time() - 300, 2)
    lines.append(sample.line(time.time(), "8.8.8.8", 53, 1, 1, "SF", src="10.10.10.1"))
    lines.append(sample.line(time.time(), "8.8.8.8", 53, 1, 1, "SF", src="192.168.1.5"))
    write(log, lines)
    monitor.ingest(conn, log)
    monitor.ingest(conn, log) # reading twice must not duplicate
    n = conn.execute("SELECT COUNT(*) FROM connections").fetchone()[0]
    assert n == len(lines) - 2 # gateway and outside hosts are ignored

def test_scan_window_features(conn, tmp_path):
    log = tmp_path / "conn.log"
    write(log, sample.scan(time.time(), ports=200))
    monitor.ingest(conn, log)
    w = monitor.windows(conn)
    assert sum(x["conns"] for x in w) == 200
    assert all(x["failed"] == 1.0 for x in w)

def test_scan_detected_normal_not(conn, tmp_path):
    log = tmp_path / "conn.log"
    write(log, sample.normal(time.time() - 25 * 60, 20))
    monitor.ingest(conn, log)
    monitor.train(conn)
    bundle = joblib.load(monitor.MODEL_FILE)

    write(log, sample.normal(time.time() - 4 * 60, 3) + sample.scan(time.time()))
    monitor.ingest(conn, log)
    results = monitor.detect(conn, bundle, minutes=5)
    normal = [r for r in results if r["failed"] == 0]
    scans = [r for r in results if r["failed"] > 0.5]
    assert scans and all(r["anomaly"] for r in scans)
    assert sum(r["anomaly"] for r in normal) <= 1
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] >= 1

def test_isolation_forest_option_trains_and_scores(conn, tmp_path):
    log = tmp_path / "conn.log"
    write(log, sample.normal(time.time() - 25 * 60, 20))
    monitor.ingest(conn, log)
    monitor.train(conn, "iforest")
    bundle = joblib.load(monitor.MODEL_FILE)
    assert bundle["kind"] == "iforest"
    write(log, sample.scan(time.time()))
    monitor.ingest(conn, log)
    assert monitor.detect(conn, bundle, minutes=5) # windows get scores
