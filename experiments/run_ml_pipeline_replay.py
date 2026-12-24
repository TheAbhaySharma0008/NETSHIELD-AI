#!/usr/bin/env python3
"""Replay held-out CSE-CIC-IDS2018 flows through the running NetShield pipeline.

Section 7 of the paper tests the classifier on its own; Section 7.6 tests the
pipeline on simulated traffic. This script joins the two: real flow records
from the paper's 20% test split (never used to train the Decision Tree) are fed,
one by one and in time order, to the same detection engine the app uses, with
the paper's Decision Tree loaded as the ML detector. Everything after that
(event normalisation, correlation, incidents, risk, agent) is the unchanged
pipeline.

What the dataset lacks, and how it is filled in (all stated in the paper):
  * The CSV has no IP addresses. Attack flows get the attacker and victim
    addresses that CIC publishes for 14 Feb 2018 (FTP-BruteForce: 18.221.219.4,
    SSH-Bruteforce: 13.58.98.64, victim 172.31.69.25). Benign flows get
    synthetic addresses: 50 internal hosts (172.31.66.10-59) talking to the
    resolver 172.31.0.2 (port 53) or to 20 external addresses in the
    documentation range 203.0.113.0/24.
  * The CSV clock is 12-hour with AM/PM dropped. Hours 1-7 are read as
    13:00-19:00. This puts the attacks at 10:33-12:10 (FTP) and 14:01-15:32
    (SSH), matching CIC's published windows (10:32-12:09 and 14:01-15:31).
    Five rows dated 1970 are dropped.
  * Source ports are not in the CSV; a random ephemeral port is used.

The replay uses every k-th test flow in time order (--every, default 20).

Run:  python experiments/run_ml_pipeline_replay.py            (all configurations)
"""
import argparse
import json
import os
import random
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "experiments/results/ml_pipeline_replay.json"

ATTACKERS = {"FTP-BruteForce": "18.221.219.4", "SSH-Bruteforce": "13.58.98.64"}
VICTIM = "172.31.69.25"
BENIGN_HOSTS = [f"172.31.66.{i}" for i in range(10, 60)]
RESOLVER = "172.31.0.2"
EXTERNAL = [f"203.0.113.{i}" for i in range(10, 30)]

CONFIGS = {
    # ML detector alone: isolates what the trained model adds to the pipeline
    "ml_only": {"port_scan": False, "brute_force": False, "port_threshold": None},
    # Everything as shipped (port-scan threshold 1 port)
    "ml_plus_rules_shipped": {"port_scan": True, "brute_force": True, "port_threshold": 1},
    # Rules with the tuned port-scan threshold from Section 7.6
    "ml_plus_rules_threshold10": {"port_scan": True, "brute_force": True, "port_threshold": 10},
}


# --------------------------------------------------------------------------- #
# Data
# --------------------------------------------------------------------------- #

def load_flows(every: int):
    import pandas as pd
    df = pd.read_csv(ROOT / "ai/dataset/02-14-2018.csv")
    test_idx = np.load(ROOT / "ai/models/decision_tree/test_indices.npy")
    features = json.loads((ROOT / "ai/models/decision_tree/features.json").read_text())["feature_names"]

    t = df.loc[test_idx].copy()
    t["_row"] = test_idx
    ts = pd.to_datetime(t["Timestamp"], format="%d/%m/%Y %H:%M:%S")
    dropped_1970 = int((ts.dt.year < 2018).sum())
    pm = ts.dt.hour < 8
    ts = ts.where(~pm, ts + pd.to_timedelta(12, unit="h"))
    t["_ts"] = ts.dt.tz_localize(timezone.utc)
    t = t[ts.dt.year >= 2018]
    t = t.sort_values(["_ts", "_row"], kind="mergesort")
    sample = t.iloc[::every]

    X = sample[features].replace([np.inf, -np.inf], np.nan).fillna(0)
    rng = random.Random(42)
    flows = []
    for (row, label, ts_, dport, proto), feats in zip(
            sample[["_row", "Label", "_ts", "Dst Port", "Protocol"]].itertuples(index=False),
            X.to_dict(orient="records")):
        if label in ATTACKERS:
            src, dst = ATTACKERS[label], VICTIM
        else:
            src = BENIGN_HOSTS[row % len(BENIGN_HOSTS)]
            dst = RESOLVER if dport == 53 else EXTERNAL[(row // 7) % len(EXTERNAL)]
        flows.append({"row": int(row), "label": label, "ts": ts_.to_pydatetime(),
                      "src": src, "dst": dst, "dport": int(dport), "proto": int(proto),
                      "sport": rng.randint(32768, 60999), "features": feats})
    info = {
        "test_rows": int(len(test_idx)), "dropped_1970_rows": dropped_1970,
        "replayed_flows": len(flows), "every": every,
        "by_label": {k: int(v) for k, v in sample["Label"].value_counts().items()},
        "time_window": [str(sample["_ts"].min()), str(sample["_ts"].max())],
        "attack_windows": {
            lab: [str(sample.loc[sample["Label"] == lab, "_ts"].min()),
                  str(sample.loc[sample["Label"] == lab, "_ts"].max())]
            for lab in ATTACKERS},
    }
    return flows, info


# --------------------------------------------------------------------------- #
# One configuration, in its own process with a fresh database
# --------------------------------------------------------------------------- #

def worker(config: str, every: int, out_path: str):
    cfg = CONFIGS[config]
    db_path = Path(tempfile.gettempdir()) / f"netshield_replay_{config}.db"
    if db_path.exists():
        db_path.unlink()
    os.environ.update({
        "DATABASE_URL": f"sqlite:///{db_path}?timeout=60",
        "APP_ENV": "development",
        "CAPTURE_ENABLED": "false",
        "RATE_LIMIT_REQUESTS": "1000000",
        "LOG_LEVEL": "ERROR",
        "AGENT_PROVIDER": "mock",
    })
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    import logging
    logging.disable(logging.WARNING)

    from fastapi.testclient import TestClient
    from sklearn.metrics import (adjusted_rand_score, completeness_score,
                                 homogeneity_score, v_measure_score)
    from backend.app.database.session import SessionLocal, init_db
    init_db()
    from backend.app.main import app
    from backend.app import lifespan
    from backend.app.detection.models import NetworkObservation
    from backend.app.domain.events.enums import Protocol
    from backend.app.database.models.security_event import SecurityEventModel
    from backend.app.database.models.incident import IncidentModel

    flows, info = load_flows(every)
    proto_map = {6: Protocol.TCP, 17: Protocol.UDP}
    result = {"config": config, "settings": cfg, "data": info}

    with TestClient(app) as client:
        engine = lifespan._detection_engine
        ml = engine.registry.get("ml_detector")
        model_meta = ml.ml_service.get_model_info() if hasattr(ml.ml_service, "get_model_info") else {}
        result["model"] = {"name": ml.ml_service.config.model_name,
                           "version": ml.ml_service.config.model_version,
                           "path": os.environ.get("ML_MODEL_PATH"),
                           "confidence_threshold": ml.confidence_threshold}
        ps = engine.registry.get("port_scan_detector")
        bf = engine.registry.get("brute_force_detector")
        ps.enabled, bf.enabled = cfg["port_scan"], cfg["brute_force"]
        if cfg["port_threshold"]:
            ps.port_threshold = cfg["port_threshold"]

        # Record, for every flow, what the ML detector returned on the live path
        outcome = {}
        current = {"row": None}
        orig_detect = ml.detect

        def recording_detect(ob):
            res = orig_detect(ob)
            outcome[current["row"]] = [(r.evidence.get("ml_prediction"), r.confidence) for r in res]
            return res
        ml.detect = recording_detect

        lat = []
        t_start = time.perf_counter()
        for f in flows:
            current["row"] = f["row"]
            ob = NetworkObservation(
                source_ip=f["src"], destination_ip=f["dst"], source_port=f["sport"],
                destination_port=f["dport"], protocol=proto_map.get(f["proto"], Protocol.TCP),
                timestamp=f["ts"], raw_metadata={"flow_features": f["features"], "replay_row": f["row"]},
            )
            t1 = time.perf_counter()
            engine.process_observation(ob)
            lat.append((time.perf_counter() - t1) * 1000)
        result["pipeline_seconds"] = time.perf_counter() - t_start
        ls = sorted(lat)
        result["latency_ms"] = {"mean": statistics.mean(lat), "p50": ls[len(ls) // 2],
                                "p95": ls[int(len(ls) * 0.95)], "max": ls[-1]}

        import gc
        from sqlalchemy.orm import Session as _S
        for o in gc.get_objects():
            if isinstance(o, _S):
                try:
                    o.commit()
                except Exception:
                    o.rollback()

        # ---- flow level: the ML detector on the live path -------------------
        labels = ["Benign", "FTP-BruteForce", "SSH-Bruteforce"]
        cm = {t: {p: 0 for p in labels} for t in labels}
        conf_attack = []
        for f in flows:
            got = outcome.get(f["row"], [])
            pred = got[0][0] if got else "Benign"
            cm[f["label"]][pred if pred in labels else "Benign"] += 1
            if got:
                conf_attack.append(got[0][1])
        attack_total = sum(1 for f in flows if f["label"] != "Benign")
        attack_flagged = sum(1 for f in flows if f["label"] != "Benign" and outcome.get(f["row"]))
        benign_total = sum(1 for f in flows if f["label"] == "Benign")
        benign_flagged = sum(1 for f in flows if f["label"] == "Benign" and outcome.get(f["row"]))
        result["ml_flow_level"] = {
            "confusion_matrix": cm,
            "attack_flows": attack_total, "attack_flows_flagged": attack_flagged,
            "attack_flow_detection_rate": attack_flagged / attack_total,
            "benign_flows": benign_total, "benign_flows_flagged": benign_flagged,
            "benign_flow_false_alarm_rate": benign_flagged / benign_total,
            "exact_class_accuracy": sum(cm[t][t] for t in labels) / len(flows),
            "ml_confidence_min": min(conf_attack) if conf_attack else None,
            "ml_confidence_mean": statistics.mean(conf_attack) if conf_attack else None,
        }

        # ---- events and incidents -------------------------------------------
        s = SessionLocal()
        events = s.query(SecurityEventModel).all()
        incidents = s.query(IncidentModel).all()
        ev = {e.event_id: {"src": e.source_ip, "type": e.event_type, "method": e.detection_method,
                           "detector": e.detector} for e in events}
        ev_to_inc = {}
        for inc in incidents:
            for eid in inc.event_ids or []:
                ev_to_inc.setdefault(eid, inc.incident_id)
        s.close()

        sessions = {ip: lab for lab, ip in ATTACKERS.items()}
        benign_set = set(BENIGN_HOSTS)
        by_det = {}
        for e in ev.values():
            key = e["detector"]
            by_det.setdefault(key, {"attack": 0, "benign": 0})
            by_det[key]["attack" if e["src"] in sessions else "benign"] += 1
        result["events"] = {"total": len(ev), "by_detector": by_det,
                            "benign_hosts_with_events": len({e["src"] for e in ev.values() if e["src"] in benign_set})}

        inc_srcs = {}
        for eid, iid in ev_to_inc.items():
            if eid in ev:
                inc_srcs.setdefault(iid, []).append(ev[eid]["src"])
        per_session = {}
        benign_only = 0
        purities = []
        dominant = {}
        for iid, srcs in inc_srcs.items():
            att = [x for x in srcs if x in sessions]
            if not att:
                benign_only += 1
                continue
            top = max(set(att), key=att.count)
            dominant[iid] = top
            purities.append(srcs.count(top) / len(srcs))
            per_session.setdefault(top, []).append(iid)
        attack_eids = [eid for eid, e in ev.items() if e["src"] in sessions]
        labels_true = [ev[e]["src"] for e in attack_eids]
        labels_pred = [ev_to_inc.get(e, f"none-{e}") for e in attack_eids]
        result["incidents"] = {
            "incidents_total": len(incidents),
            "attack_incidents": len(dominant),
            "benign_only_incidents": benign_only,
            "sessions_escalated": {sessions[ip]: ip in per_session for ip in sessions},
            "incidents_per_session": {sessions[ip]: len(per_session.get(ip, [])) for ip in sessions},
            "events_per_session_incident": {
                sessions[ip]: [len([e for e, i in ev_to_inc.items() if i == iid]) for iid in per_session.get(ip, [])]
                for ip in sessions},
            "mean_incident_purity": statistics.mean(purities) if purities else None,
            "attack_events_in_an_incident": sum(1 for x in labels_pred if not x.startswith("none-")) / max(1, len(labels_pred)),
        }
        if len(set(labels_true)) > 1:
            result["correlation_quality"] = {
                "homogeneity": homogeneity_score(labels_true, labels_pred),
                "completeness": completeness_score(labels_true, labels_pred),
                "v_measure": v_measure_score(labels_true, labels_pred),
                "adjusted_rand_index": adjusted_rand_score(labels_true, labels_pred),
            }

        # ---- risk: is the ML-confidence factor now used? ---------------------
        from backend.app.risk.engine import RiskEngine
        from backend.app.risk.enums import ReasonCode
        from backend.app.database.repositories.incident_repository import IncidentRepository
        from backend.app.database.repositories.security_event_repository import SecurityEventRepository
        s = SessionLocal()
        irepo, erepo, reng = IncidentRepository(s), SecurityEventRepository(s), RiskEngine()
        risk = []
        for iid in dominant:
            d = irepo.get_by_id(iid)
            evs = [x for x in (erepo.get_by_id(e) for e in d.event_ids) if x]
            a1, a2 = reng.assess(d, evs), reng.assess(d, evs)
            mlf = [f for f in a1.factors if f.reason_code == ReasonCode.HIGH_ML_CONFIDENCE]
            risk.append({"incident": iid, "session": sessions[dominant[iid]],
                         "score": a1.risk_score, "level": a1.risk_level.value,
                         "deterministic": a1.risk_score == a2.risk_score,
                         "ml_factor_points": round(mlf[0].contribution, 2) if mlf else 0.0})
        s.close()
        result["risk"] = risk

        # ---- agent -----------------------------------------------------------
        from experiments.run_framework_evaluation import _login_admin_and_analyst
        tok = _login_admin_and_analyst(client)
        h = {"Authorization": f"Bearer {tok['analyst']}"}
        runs = ok = 0
        for iid in dominant:
            r = client.post("/api/v1/agents/investigate", headers=h,
                            json={"purpose": "investigate_incident", "incident_id": iid})
            runs += 1
            ok += int(r.status_code == 200 and r.json().get("status") == "COMPLETED")
        recs = client.get("/api/v1/response-recommendations/statistics",
                          headers={"Authorization": f"Bearer {tok['admin']}"}).json()
        result["agent"] = {"investigations": runs, "completed": ok,
                           "recommendations_approved_without_human": recs.get("approved")}

    Path(out_path).write_text(json.dumps(result, indent=2, default=str))


def risk_without_ml_factor(config: str):
    """Re-assess the attack incidents left in a configuration's database with
    the ML-confidence weight set to 0, to show what that factor adds."""
    os.environ["DATABASE_URL"] = f"sqlite:///{Path(tempfile.gettempdir()) / f'netshield_replay_{config}.db'}"
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    import logging
    logging.disable(logging.WARNING)
    import backend.app.main  # noqa: F401
    from backend.app.database.session import SessionLocal
    from backend.app.database.models.incident import IncidentModel
    from backend.app.database.repositories.incident_repository import IncidentRepository
    from backend.app.database.repositories.security_event_repository import SecurityEventRepository
    from backend.app.risk.engine import RiskEngine
    from backend.app.risk.config import RiskConfig
    s = SessionLocal()
    irepo, erepo = IncidentRepository(s), SecurityEventRepository(s)
    with_ml, without_ml = RiskEngine(), RiskEngine(RiskConfig(weight_ml_confidence=0.0))
    sessions = {ip: lab for lab, ip in ATTACKERS.items()}
    out = []
    for m in s.query(IncidentModel).all():
        d = irepo.get_by_id(m.incident_id)
        evs = erepo.get_by_ids(d.event_ids)
        srcs = [e.source_ip for e in evs if e.source_ip in sessions]
        if not srcs:
            continue
        # Fill the incident's attack stages as the fixed incident engine now
        # does (the runs were made before that fix; nothing else depends on it)
        if not d.metadata.get("attack_stages"):
            from backend.app.incidents.engine import IncidentEngine
            from backend.app.database.repositories.correlation_repository import CorrelationRepository
            group = CorrelationRepository(s).get_group(d.correlation_group_id) if d.correlation_group_id else None
            IncidentEngine()._record_attack_stages(d, group, evs)
        a, b = with_ml.assess(d, evs), without_ml.assess(d, evs)
        out.append({"session": sessions[max(set(srcs), key=srcs.count)],
                    "score_with_ml_factor": a.risk_score, "level_with_ml_factor": a.risk_level.value,
                    "score_without_ml_factor": b.risk_score, "level_without_ml_factor": b.risk_level.value,
                    "factors": {f.reason_code.value: f.contribution for f in a.factors}})
    s.close()
    return out


def equivalence_check():
    """Classify all 209,715 test flows through the app's ML service (the same
    code the ML detector calls) and compare with the paper's confusion matrix."""
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    import logging
    logging.disable(logging.WARNING)
    import pandas as pd
    import backend.app.main  # noqa: F401  (import order the app uses; avoids a circular import)
    from backend.app.ml.config import MLConfig
    from backend.app.ml.service import MLService
    d = ROOT / "ai/models/decision_tree"
    svc = MLService(MLConfig(model_path=str(d / "model.pkl"), encoder_path=str(d / "encoder.pkl"),
                             feature_schema_path=str(d / "features.json"), allow_pickle=True))
    assert svc.initialize()
    df = pd.read_csv(ROOT / "ai/dataset/02-14-2018.csv")
    idx = np.load(d / "test_indices.npy")
    feats = json.loads((d / "features.json").read_text())["feature_names"]
    X = df.loc[idx, feats].replace([np.inf, -np.inf], np.nan).fillna(0)
    y = df.loc[idx, "Label"].tolist()
    labels = ["Benign", "FTP-BruteForce", "SSH-Bruteforce"]
    cm = {t: {p: 0 for p in labels} for t in labels}
    t0 = time.perf_counter()
    for rec, true in zip(X.to_dict(orient="records"), y):
        cm[true][svc.predict_features(rec).prediction] += 1
    secs = time.perf_counter() - t0
    ref = json.loads((d / "provenance.json").read_text())["confusion_matrix"]
    same = [[cm[t][p] for p in labels] for t in labels] == ref
    return {"flows": len(y), "confusion_matrix": cm, "matches_paper_confusion_matrix": same,
            "errors": sum(cm[t][p] for t in labels for p in labels if t != p),
            "mean_ms_per_flow": secs * 1000 / len(y)}


def main():
    # --risk-ablation: add risk with and without the ML factor to the results,
    # re-assessed from the databases the runs left behind.
    if "--risk-ablation" in sys.argv:
        results = json.loads(OUT.read_text())
        for r in results:
            out = Path(tempfile.gettempdir()) / f"risk_{r['config']}.json"
            subprocess.run([sys.executable, __file__, "--risk-worker", r["config"], str(out)], check=True, cwd=ROOT)
            r["risk_ml_factor_ablation"] = json.loads(out.read_text())
        OUT.write_text(json.dumps(results, indent=2, default=str))
        print(json.dumps([r["risk_ml_factor_ablation"] for r in results], indent=1)[:3000])
        return
    if "--risk-worker" in sys.argv:
        i = sys.argv.index("--risk-worker")
        Path(sys.argv[i + 2]).write_text(json.dumps(risk_without_ml_factor(sys.argv[i + 1]), default=str))
        return
    ap = argparse.ArgumentParser()
    ap.add_argument("--worker", action="store_true")
    ap.add_argument("--config", default=None)
    ap.add_argument("--every", type=int, default=20)
    ap.add_argument("--out", default=None)
    ap.add_argument("--equivalence", action="store_true",
                    help="only check the live ML path against the paper on all test flows")
    a = ap.parse_args()
    if a.equivalence:
        r = equivalence_check()
        out = ROOT / "experiments/results/ml_live_path_equivalence.json"
        out.write_text(json.dumps(r, indent=2))
        print(json.dumps(r, indent=2))
        return
    if a.worker:
        worker(a.config, a.every, a.out)
        return
    configs = [a.config] if a.config else list(CONFIGS)
    results = []
    for c in configs:
        out = Path(tempfile.gettempdir()) / f"replay_{c}.json"
        print(f"running {c} ...", flush=True)
        subprocess.run([sys.executable, __file__, "--worker", "--config", c,
                        "--every", str(a.every), "--out", str(out)], check=True, cwd=ROOT)
        results.append(json.loads(out.read_text()))
        r = results[-1]
        print(f"  {r['data']['replayed_flows']} flows, {r['pipeline_seconds']:.0f} s, "
              f"attack flows flagged {r['ml_flow_level']['attack_flow_detection_rate']:.4f}, "
              f"benign flagged {r['ml_flow_level']['benign_flows_flagged']}, "
              f"incidents {r['incidents']['incidents_total']}", flush=True)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(results, indent=2, default=str))
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
