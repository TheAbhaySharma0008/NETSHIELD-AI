#!/usr/bin/env python3
"""Write a small file of real held-out CICIDS2018 flows for the Attack Simulator.

Takes 200 consecutive flows of each class from the paper's 20% test split (rows
the Decision Tree never saw in training): FTP-BruteForce from 11:00, SSH-Bruteforce
from 14:30 and Benign from 09:30 on 14 Feb 2018. The CSV's 12-hour clock is read
as in experiments/run_ml_pipeline_replay.py (hours 1-7 are afternoon).

Output: ai/dataset/demo_test_flows.csv (Label, Time, and the 78 model features).
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
MODEL = ROOT / "ai/models/decision_tree"
START = {"FTP-BruteForce": "11:00:00", "SSH-Bruteforce": "14:30:00", "Benign": "09:30:00"}
PER_CLASS = 200


def main():
    df = pd.read_csv(ROOT / "ai/dataset/02-14-2018.csv")
    idx = np.load(MODEL / "test_indices.npy")
    feats = json.loads((MODEL / "features.json").read_text())["feature_names"]
    t = df.loc[idx].copy()
    ts = pd.to_datetime(t["Timestamp"], format="%d/%m/%Y %H:%M:%S")
    ts = ts.where(ts.dt.hour >= 8, ts + pd.to_timedelta(12, unit="h"))
    t["Time"] = ts
    t["_row"] = idx
    t = t[ts.dt.year >= 2018].sort_values(["Time", "_row"], kind="mergesort")
    parts = []
    for label, start in START.items():
        sel = t[(t["Label"] == label) & (t["Time"] >= pd.Timestamp(f"2018-02-14 {start}"))].head(PER_CLASS)
        parts.append(sel)
    out = pd.concat(parts)
    out[feats] = out[feats].replace([np.inf, -np.inf], np.nan).fillna(0)
    out["Time"] = out["Time"].dt.strftime("%Y-%m-%dT%H:%M:%S")
    path = ROOT / "ai/dataset/demo_test_flows.csv"
    out[["Label", "Time"] + feats].to_csv(path, index=False)
    print(f"wrote {len(out)} flows to {path} ({path.stat().st_size // 1024} KB)")
    print(out.groupby("Label")["Time"].agg(["min", "max", "count"]))


if __name__ == "__main__":
    main()
