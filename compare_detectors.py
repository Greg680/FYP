"""
detectors(still deciding WIP): Isolation Forest vs Local Outlier Factor, on the same generated traffic, over 10 random runs.
use: python compare_detectors.py
"""
import os
import random
import sys
import numpy as np
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests")) #used to reach tests folder
import monitor
import sample_traffic as sample

def to_features(lines):
    path = "/tmp/compare_conn.log"
    open(path, "w").write(sample.HEADER + "".join(lines))
    monitor.DB_FILE = ":memory:"
    conn = monitor.db()
    monitor.ingest(conn, path)
    return np.array([monitor.features(w) for w in monitor.windows(conn)])

results = {"iforest": [], "lof": []}
for seed in range(10):
    random.seed(seed)
    train = to_features(sample.normal(0, 20))
    test = to_features(sample.normal(5000, 10))
    scan = to_features(sample.scan(9000))
    for kind in results:
        model, th, _ = monitor.fit_detector(train, kind)
        fp = (-model.score_samples(test) > th).mean()
        ratio = (-model.score_samples(scan)).max() / th
        results[kind].append((fp, ratio))

names = {"iforest": "Isolation Forest", "lof": "LOF"}
print(f"{'Detector':<18}{'False positives':>17}{'Scan score / threshold':>25}")
for kind, r in results.items():
    r = np.array(r)
    print(f"{names[kind]:<18}{r[:, 0].mean():>16.1%} {r[:, 1].min():>14.2f} (worst run)")
print("\nScan score / threshold above 1 = detected. Close to 1 = fragile detection.")
