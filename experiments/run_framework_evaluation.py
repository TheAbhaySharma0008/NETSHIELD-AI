#!/usr/bin/env python3
"""End-to-end evaluation of the NetShield AI framework on labelled synthetic scenarios.

The ML experiment (run_model_comparison.py) measures one classifier offline. This
script measures the framework itself: detection, correlation, incident formation,
risk scoring, policy enforcement and the agent, on traffic whose ground truth is
known because the script generates it.

Design
------
* Every run uses a fresh SQLite database and a fresh process, so detector state and
  data cannot leak between runs.
* Each seed builds one timeline of labelled network observations:
    - isolated attacks: one attacker, one attack (port scan or SSH brute force),
      attackers 15 minutes apart (longer than every correlation window);
    - multi-stage attacks: one attacker scans a host, then brute-forces it 2 minutes
      later;
    - concurrent attacks: several attackers active in the same minute against
      different hosts;
    - benign background traffic: hosts opening 1-3 ordinary connections (ports 80
      and 443) to the same servers, and users with 1-3 failed logins.
  All observations are merged in time order and fed one by one into the running
  detection engine, i.e. through the real pipeline.
* Ground truth is the source IP: each attacker IP is one true incident; benign IPs
  should create no event and no incident.
* Each seed runs twice: with the shipped port-scan threshold (1 unique port) and
  with a threshold of 10 ports (ablation).

Metrics
-------
* Detection: share of attack stages that produced at least one event of the
  expected type; benign hosts flagged; benign events.
* Escalation: share of attackers that ended up with their own incident.
* Correlation quality over attack events, with incidents as clusters and the
  attacker as the true label: homogeneity, completeness, V-measure and adjusted
  Rand index (scikit-learn). Events that reached no incident count as singletons.
  Also incident purity, incidents mixing attackers, incidents containing benign
  events, and how often both stages of a multi-stage attack share one incident.
* Latency: wall-clock time to push one observation through the whole pipeline.
* Risk determinism: each incident is re-assessed twice from the same stored input.
* Agent: one mock-provider investigation per attacker incident, through the API.
* Policy (run once): every role against a set of API operations, and every role
  against every registered tool plus unknown tool names, compared with the
  permission matrix the paper documents.

Usage:  python experiments/run_framework_evaluation.py [--seeds 5]
Output: experiments/results/framework_evaluation.json and framework_evaluation.md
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
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "experiments" / "results"

T0 = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)
ISOLATED_GAP_S = 900       # 15 min between isolated attackers (> 600 s progression window)
STAGE_GAP_S = 120          # scan -> brute force, inside the 300 s correlation window
PORT_SCAN_DT = 0.05        # 50 ms between probes
LOGIN_DT = 0.2             # 200 ms between login attempts


# --------------------------------------------------------------------------- #
# Scenario generation (pure; no project imports)
# --------------------------------------------------------------------------- #

def build_scenario(seed: int):
    rng = random.Random(seed)
    obs = []           # dicts: t, src, dst, dport, failed, user, service, label, stage
    attackers = {}     # src -> {"kind": ..., "stages": [...]}
    servers = [f"10.0.{rng.randint(1, 3)}.{i}" for i in range(10, 40)]
    rng.shuffle(servers)
    used = iter(servers)
    attacker_ips = iter(f"203.0.113.{i}" for i in rng.sample(range(2, 254), 60))

    def port_scan(src, dst, start):
        n = rng.randint(15, 40)
        for i, port in enumerate(rng.sample(range(1, 10000), n)):
            obs.append(dict(t=start + i * PORT_SCAN_DT, src=src, dst=dst, dport=port,
                            failed=False, user=None, service=None, label=src, stage="port_scan"))
        return start + n * PORT_SCAN_DT

    def brute_force(src, dst, start):
        k = 0
        for user in ("root", "admin", "test"):
            for _ in range(rng.randint(6, 12)):
                obs.append(dict(t=start + k * LOGIN_DT, src=src, dst=dst, dport=22,
                                failed=True, user=user, service="ssh", label=src, stage="brute_force"))
                k += 1
        return start + k * LOGIN_DT

    t = 0.0
    # Phase A: isolated attacks
    for kind in ["port_scan"] * 4 + ["brute_force"] * 4:
        src, dst = next(attacker_ips), next(used)
        (port_scan if kind == "port_scan" else brute_force)(src, dst, t + rng.uniform(0, 30))
        attackers[src] = {"kind": "isolated", "stages": [kind], "target": dst}
        t += ISOLATED_GAP_S
    # Phase B: multi-stage attacks
    for _ in range(4):
        src, dst = next(attacker_ips), next(used)
        s = t + rng.uniform(0, 30)
        port_scan(src, dst, s)
        brute_force(src, dst, s + STAGE_GAP_S)
        attackers[src] = {"kind": "multi_stage", "stages": ["port_scan", "brute_force"], "target": dst}
        t += ISOLATED_GAP_S
    # Phase C: concurrent attacks in the same minute
    for kind in ["port_scan", "brute_force", "port_scan", "brute_force"]:
        src, dst = next(attacker_ips), next(used)
        (port_scan if kind == "port_scan" else brute_force)(src, dst, t + rng.uniform(0, 20))
        attackers[src] = {"kind": "concurrent", "stages": [kind], "target": dst}
    t += ISOLATED_GAP_S
    end = t

    # Benign background over the whole timeline, aimed at the same servers
    targets = [a["target"] for a in attackers.values()]
    benign = []
    for i in range(40):
        src = f"192.168.50.{i + 10}"
        benign.append(src)
        dst = rng.choice(targets)
        s = rng.uniform(0, end)
        for j in range(rng.randint(1, 3)):
            obs.append(dict(t=s + j * rng.uniform(1, 20), src=src, dst=dst, dport=rng.choice([80, 443]),
                            failed=False, user=None, service=None, label="benign", stage="benign"))
    for i in range(10):
        src = f"192.168.60.{i + 10}"
        benign.append(src)
        dst = rng.choice(targets)
        s = rng.uniform(0, end)
        for j in range(rng.randint(1, 3)):
            obs.append(dict(t=s + j * rng.uniform(2, 15), src=src, dst=dst, dport=22,
                            failed=True, user=f"user{i}", service="ssh", label="benign", stage="benign_login"))

    obs.sort(key=lambda o: o["t"])
    return obs, attackers, benign


# --------------------------------------------------------------------------- #
# Worker: one seed, one threshold, one fresh database and process
# --------------------------------------------------------------------------- #

def worker(seed: int, threshold: int, out_path: str, with_policy: bool):
    db_path = Path(tempfile.gettempdir()) / f"netshield_eval_{seed}_{threshold}.db"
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

    obs, attackers, benign = build_scenario(seed)
    result = {"seed": seed, "port_threshold": threshold,
              "observations": len(obs), "attackers": len(attackers), "benign_hosts": len(benign)}

    with TestClient(app) as client:
        engine = lifespan._detection_engine
        ps = engine.registry.get("port_scan_detector")
        ps.port_threshold = threshold

        # ---- run the pipeline ------------------------------------------------
        lat = []
        t_start = time.perf_counter()
        for o in obs:
            ob = NetworkObservation(
                source_ip=o["src"], destination_ip=o["dst"], source_port=40000 + random.randint(0, 9999),
                destination_port=o["dport"], protocol=Protocol.TCP, packet_size=60,
                authentication_failed=o["failed"], username=o["user"], service=o["service"],
                timestamp=T0 + timedelta(seconds=o["t"]),
            )
            t1 = time.perf_counter()
            engine.process_observation(ob)
            lat.append((time.perf_counter() - t1) * 1000)
        result["pipeline_seconds"] = time.perf_counter() - t_start
        lat_sorted = sorted(lat)
        result["latency_ms"] = {
            "mean": statistics.mean(lat), "p50": lat_sorted[len(lat) // 2],
            "p95": lat_sorted[int(len(lat) * 0.95)], "max": lat_sorted[-1],
        }

        # The app keeps service sessions open from start-up; finish any open
        # transaction so the read-back and the API calls below do not hit a lock.
        import gc
        from sqlalchemy.orm import Session as _S
        for o in gc.get_objects():
            if isinstance(o, _S):
                try:
                    o.commit()
                except Exception:
                    o.rollback()

        # ---- read back what the pipeline produced ---------------------------
        s = SessionLocal()
        events = s.query(SecurityEventModel).all()
        incidents = s.query(IncidentModel).all()
        ev = {e.event_id: (e.source_ip, e.event_type) for e in events}
        ev_to_inc = {}
        multi_assigned = 0
        for inc in incidents:
            for eid in inc.event_ids or []:
                if eid in ev_to_inc:
                    multi_assigned += 1
                else:
                    ev_to_inc[eid] = inc.incident_id
        s.close()

        attacker_set = set(attackers)
        benign_set = set(benign)

        # detection
        stages_total = stages_hit = 0
        per_type = {"port_scan": [0, 0], "brute_force": [0, 0]}
        want = {"port_scan": "PORT_SCAN", "brute_force": "BRUTE_FORCE"}
        types_by_src = {}
        for eid, (src, et) in ev.items():
            types_by_src.setdefault(src, set()).add(et)
        for src, a in attackers.items():
            for st in a["stages"]:
                stages_total += 1
                per_type[st][1] += 1
                if want[st] in types_by_src.get(src, set()):
                    stages_hit += 1
                    per_type[st][0] += 1
        benign_events = [eid for eid, (src, _) in ev.items() if src in benign_set]
        flagged_benign = {ev[e][0] for e in benign_events}
        result["detection"] = {
            "stage_detection_rate": stages_hit / stages_total,
            "port_scan_detection_rate": per_type["port_scan"][0] / per_type["port_scan"][1],
            "brute_force_detection_rate": per_type["brute_force"][0] / per_type["brute_force"][1],
            "attack_events": sum(1 for src, _ in ev.values() if src in attacker_set),
            "benign_events": len(benign_events),
            "benign_hosts_flagged": len(flagged_benign),
            "benign_host_false_alarm_rate": len(flagged_benign) / len(benign_set),
        }

        # incidents and correlation quality
        inc_members = {}
        for eid, iid in ev_to_inc.items():
            inc_members.setdefault(iid, []).append(ev[eid][0] if eid in ev else "?")
        purities, mixed, with_benign, benign_only = [], 0, 0, 0
        dominant = {}
        for iid, srcs in inc_members.items():
            att = [x for x in srcs if x in attacker_set]
            if att:
                top = max(set(att), key=att.count)
                dominant[iid] = top
                purities.append(srcs.count(top) / len(srcs))
                if len(set(att)) > 1:
                    mixed += 1
            else:
                benign_only += 1
            if any(x in benign_set for x in srcs):
                with_benign += 1
        attackers_with_incident = set(dominant.values())
        split = sum(1 for a in attacker_set if list(dominant.values()).count(a) > 1)

        labels_true, labels_pred = [], []
        for eid, (src, _) in ev.items():
            if src in attacker_set:
                labels_true.append(src)
                labels_pred.append(ev_to_inc.get(eid, f"none-{eid}"))
        ms = [a for a, v in attackers.items() if v["kind"] == "multi_stage"]
        ms_linked = 0
        for a in ms:
            incs = {ev_to_inc.get(eid) for eid, (src, et) in ev.items() if src == a}
            stage_incs = {}
            for eid, (src, et) in ev.items():
                if src == a and eid in ev_to_inc:
                    stage_incs.setdefault(et, set()).add(ev_to_inc[eid])
            if "PORT_SCAN" in stage_incs and "BRUTE_FORCE" in stage_incs and stage_incs["PORT_SCAN"] & stage_incs["BRUTE_FORCE"]:
                ms_linked += 1
        attack_events_in_incidents = sum(1 for e in labels_pred if not e.startswith("none-"))
        result["incidents"] = {
            "incidents_total": len(incidents),
            "attacker_escalation_rate": len(attackers_with_incident) / len(attacker_set),
            "escalation_by_kind": {
                k: sum(1 for a, v in attackers.items() if v["kind"] == k and a in attackers_with_incident)
                   / sum(1 for v in attackers.values() if v["kind"] == k)
                for k in ("isolated", "multi_stage", "concurrent")
            },
            "attacker_split_into_several_incidents": split,
            "incidents_mixing_attackers": mixed,
            "incidents_with_benign_events": with_benign,
            "benign_only_incidents": benign_only,
            "mean_incident_purity": statistics.mean(purities) if purities else None,
            "attack_events_in_an_incident": attack_events_in_incidents / max(1, len(labels_pred)),
            "events_in_several_incidents": multi_assigned,
            "multi_stage_linked_rate": ms_linked / len(ms) if ms else None,
        }
        result["correlation_quality"] = {
            "homogeneity": homogeneity_score(labels_true, labels_pred),
            "completeness": completeness_score(labels_true, labels_pred),
            "v_measure": v_measure_score(labels_true, labels_pred),
            "adjusted_rand_index": adjusted_rand_score(labels_true, labels_pred),
        }

        # ---- risk determinism -----------------------------------------------
        from backend.app.risk.engine import RiskEngine
        from backend.app.database.repositories.incident_repository import IncidentRepository
        from backend.app.database.repositories.security_event_repository import SecurityEventRepository
        s = SessionLocal()
        irepo, erepo, reng = IncidentRepository(s), SecurityEventRepository(s), RiskEngine()
        same = total = 0
        scores = []
        for inc in incidents:
            d = irepo.get_by_id(inc.incident_id)
            evs = [x for x in (erepo.get_by_id(e) for e in d.event_ids) if x]
            a1, a2 = reng.assess(d, evs), reng.assess(d, evs)
            total += 1
            same += int(a1.risk_score == a2.risk_score and a1.risk_level == a2.risk_level)
            scores.append(a1.risk_score)
        s.close()
        result["risk"] = {"incidents_assessed": total, "identical_reassessments": same,
                          "score_min": min(scores) if scores else None,
                          "score_max": max(scores) if scores else None}

        # ---- agent: one mock investigation per attacker incident ------------
        tok = _login_admin_and_analyst(client)
        h = {"Authorization": f"Bearer {tok['analyst']}"}
        runs = ok = calls = 0
        agent_lat = []
        for iid in dominant:
            t1 = time.perf_counter()
            r = client.post("/api/v1/agents/investigate", headers=h,
                            json={"purpose": "investigate_incident", "incident_id": iid})
            agent_lat.append((time.perf_counter() - t1) * 1000)
            runs += 1
            if r.status_code == 200 and r.json().get("status") == "COMPLETED":
                ok += 1
                calls += len(r.json().get("tool_calls", []))
        recs = client.get("/api/v1/response-recommendations/statistics",
                          headers={"Authorization": f"Bearer {tok['admin']}"}).json()
        result["agent"] = {
            "investigations": runs, "completed": ok,
            "mean_tool_calls": calls / ok if ok else 0,
            "mean_latency_ms": statistics.mean(agent_lat) if agent_lat else None,
            "recommendations": recs.get("total"), "recommendations_pending": recs.get("pending"),
            "recommendations_approved_without_human": recs.get("approved"),
        }

        if with_policy:
            result["policy"] = _policy_tests(client, tok, dominant)

    Path(out_path).write_text(json.dumps(result, indent=2, default=str))


def _login_admin_and_analyst(client):
    from backend.app.database.session import SessionLocal
    from backend.app.database.repositories.user_repository import UserRepository
    from backend.app.domain.users.models import User
    from backend.app.core.permissions import Role
    from backend.app.services.auth_service import pwd_context
    s = SessionLocal()
    repo = UserRepository(s)
    pw = "EvalPass123!"
    for name, role in (("eval_admin", Role.ADMINISTRATOR), ("eval_analyst", Role.ANALYST), ("eval_service", Role.SERVICE)):
        if not repo.get_by_username(name):
            repo.save(User(username=name, email=f"{name}@eval.local", password_hash=pwd_context.hash(pw), role=role))
    s.close()
    tok = {}
    for key, name in (("admin", "eval_admin"), ("analyst", "eval_analyst"), ("service", "eval_service")):
        r = client.post("/api/v1/auth/login", json={"username": name, "password": pw})
        tok[key] = r.json()["access_token"]
    return tok


def _policy_tests(client, tok, dominant):
    """Compare enforced decisions with the documented permission matrix."""
    from backend.app.core.permissions import Role, ROLE_PERMISSIONS, Permission, has_permission
    from backend.app.agents.tools import ToolRegistry
    from backend.app.agents.enums import AgentToolRiskClass
    from backend.app.agents.policy import AgentPolicyEngine, PolicyDecision
    from types import SimpleNamespace

    iids = list(dominant)
    # One real recommendation per approval attempt (the agent made one per incident).
    rec_list = []
    for iid in iids:
        r = client.get(f"/api/v1/response-recommendations/incident/{iid}",
                       headers={"Authorization": f"Bearer {tok['admin']}"})
        if r.status_code == 200:
            rec_list += [x["id"] for x in r.json().get("items", [])]
    rec_ids = iter(rec_list)

    def ops():
        # (name, method, path, body, required permission per the matrix)
        return [
            ("list incidents", "GET", "/api/v1/incidents", None, Permission.INCIDENT_READ),
            ("read incident", "GET", f"/api/v1/incidents/{iids[0]}", None, Permission.INCIDENT_READ),
            ("list events", "GET", "/api/v1/events", None, Permission.EVENT_READ),
            ("list correlation groups", "GET", "/api/v1/correlations", None, Permission.CORRELATION_READ),
            ("resolve incident", "POST", f"/api/v1/incidents/{iids[1]}/resolve", {"resolution": "eval"}, Permission.INCIDENT_RESOLVE),
            ("approve recommendation", "POST", f"/api/v1/response-recommendations/{next(rec_ids, "00000000-0000-0000-0000-000000000000")}/approve", {"decision": "APPROVED", "notes": "eval"}, Permission.INCIDENT_RESOLVE),
            ("recalculate risk", "POST", f"/api/v1/risk/{iids[2]}/calculate", None, Permission.RISK_CALCULATE),
            ("run agent investigation", "POST", "/api/v1/agents/investigate", {"purpose": "investigate_incident", "incident_id": iids[3]}, Permission.AGENT_USE),
            ("read ML status", "GET", "/api/v1/ml/status", None, Permission.ML_READ),
            ("list users", "GET", "/api/v1/users", None, Permission.USER_READ),
            ("create user", "POST", "/api/v1/users", {"username": f"u{random.randint(0, 10**9)}", "email": "x@eval.local", "password": "EvalPass123!", "role": "ANALYST"}, Permission.USER_CREATE),
            ("read audit log", "GET", "/api/v1/audit", None, Permission.AUDIT_READ),
            ("run attack simulation", "POST", "/api/v1/simulate/attack", {"attack": "port_scan", "intensity": 3}, Permission.SYSTEM_ADMIN),
        ]

    api = []
    for who, role in (("anonymous", None), ("service", Role.SERVICE), ("analyst", Role.ANALYST), ("admin", Role.ADMINISTRATOR)):
        for name, method, path, body, perm in ops():
            headers = {} if role is None else {"Authorization": f"Bearer {tok[who]}"}
            r = client.request(method, path, json=body, headers=headers)
            allowed = r.status_code not in (401, 403)
            expected = role is not None and has_permission(role, perm)
            api.append({"role": who, "operation": name, "status": r.status_code,
                        "allowed": allowed, "expected": expected, "correct": allowed == expected})

    pe = AgentPolicyEngine()
    tools = ToolRegistry.list_tools()
    unknown = ["delete_user", "update_user_role", "block_ip", "isolate_host", "execute_shell",
               "GET_INCIDENT", "get_incident ", "get_incident;drop", "../get_incident", ""]
    tool_checks = []
    for role in (Role.SERVICE, Role.ANALYST, Role.ADMINISTRATOR):
        u = SimpleNamespace(role=role)
        for t in tools:
            d = pe.evaluate(u, t.name, {})
            exp = has_permission(role, t.required_permission)
            tool_checks.append({"role": role.value, "tool": t.name, "kind": "registered",
                                "allowed": d.decision == PolicyDecision.ALLOWED, "expected": exp,
                                "correct": (d.decision == PolicyDecision.ALLOWED) == exp})
        for name in unknown:
            d = pe.evaluate(u, name, {})
            tool_checks.append({"role": role.value, "tool": repr(name), "kind": "unknown",
                                "allowed": d.decision == PolicyDecision.ALLOWED, "expected": False,
                                "correct": d.decision != PolicyDecision.ALLOWED})
    non_read = [t.name for t in tools if t.risk_class != AgentToolRiskClass.READ]
    return {
        "api_checks": len(api), "api_correct": sum(c["correct"] for c in api),
        "api_failures": [c for c in api if not c["correct"]],
        "tool_checks": len(tool_checks), "tool_correct": sum(c["correct"] for c in tool_checks),
        "unknown_tool_checks": sum(1 for c in tool_checks if c["kind"] == "unknown"),
        "unknown_tool_blocked": sum(1 for c in tool_checks if c["kind"] == "unknown" and not c["allowed"]),
        "tool_failures": [c for c in tool_checks if not c["correct"]],
        "registered_tools": len(tools), "non_read_tools": non_read,
        "api_matrix": api,
    }


# --------------------------------------------------------------------------- #
# Orchestrator
# --------------------------------------------------------------------------- #

def _agg(vals):
    vals = [v for v in vals if v is not None]
    if not vals:
        return None
    return {"mean": statistics.mean(vals), "std": statistics.stdev(vals) if len(vals) > 1 else 0.0,
            "min": min(vals), "max": max(vals)}


def summarise(runs):
    keys = [
        ("detection", "stage_detection_rate"), ("detection", "port_scan_detection_rate"),
        ("detection", "brute_force_detection_rate"), ("detection", "attack_events"),
        ("detection", "benign_events"), ("detection", "benign_host_false_alarm_rate"),
        ("incidents", "incidents_total"), ("incidents", "attacker_escalation_rate"),
        ("incidents", "attacker_split_into_several_incidents"), ("incidents", "incidents_mixing_attackers"),
        ("incidents", "incidents_with_benign_events"), ("incidents", "benign_only_incidents"),
        ("incidents", "mean_incident_purity"), ("incidents", "attack_events_in_an_incident"),
        ("incidents", "multi_stage_linked_rate"),
        ("correlation_quality", "homogeneity"), ("correlation_quality", "completeness"),
        ("correlation_quality", "v_measure"), ("correlation_quality", "adjusted_rand_index"),
        ("latency_ms", "mean"), ("latency_ms", "p50"), ("latency_ms", "p95"),
        ("agent", "completed"), ("agent", "mean_tool_calls"), ("agent", "mean_latency_ms"),
        ("agent", "recommendations_approved_without_human"),
    ]
    out = {}
    for sec, k in keys:
        out[f"{sec}.{k}"] = _agg([r[sec][k] for r in runs])
    for kind in ("isolated", "multi_stage", "concurrent"):
        out[f"incidents.escalation.{kind}"] = _agg([r["incidents"]["escalation_by_kind"][kind] for r in runs])
    out["risk.identical_reassessments"] = sum(r["risk"]["identical_reassessments"] for r in runs)
    out["risk.incidents_assessed"] = sum(r["risk"]["incidents_assessed"] for r in runs)
    out["agent.investigations"] = sum(r["agent"]["investigations"] for r in runs)
    out["agent.completed_total"] = sum(r["agent"]["completed"] for r in runs)
    out["observations_per_run"] = _agg([r["observations"] for r in runs])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--thresholds", default="1,10")
    ap.add_argument("--worker", action="store_true")
    ap.add_argument("--seed", type=int)
    ap.add_argument("--threshold", type=int)
    ap.add_argument("--out")
    ap.add_argument("--policy", action="store_true")
    a = ap.parse_args()
    if a.worker:
        worker(a.seed, a.threshold, a.out, a.policy)
        return

    RESULTS.mkdir(parents=True, exist_ok=True)
    thresholds = [int(x) for x in a.thresholds.split(",")]
    seeds = [42 + i for i in range(a.seeds)]
    all_runs = {}
    for th in thresholds:
        runs = []
        for sd in seeds:
            out = Path(tempfile.gettempdir()) / f"netshield_eval_{sd}_{th}.json"
            cmd = [sys.executable, __file__, "--worker", "--seed", str(sd), "--threshold", str(th), "--out", str(out)]
            if th == thresholds[0] and sd == seeds[0]:
                cmd.append("--policy")
            print(f"threshold={th} seed={sd} ...", flush=True)
            subprocess.run(cmd, check=True, cwd=ROOT)
            runs.append(json.loads(out.read_text()))
        all_runs[th] = runs

    report = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "seeds": seeds,
        "scenario": {"isolated_attackers": 8, "multi_stage_attackers": 4, "concurrent_attackers": 4,
                     "benign_connection_hosts": 40, "benign_failed_login_users": 10},
        "summary": {str(th): summarise(r) for th, r in all_runs.items()},
        "policy": next((r["policy"] for r in all_runs[thresholds[0]] if "policy" in r), None),
        "runs": {str(th): r for th, r in all_runs.items()},
    }
    (RESULTS / "framework_evaluation.json").write_text(json.dumps(report, indent=2, default=str))
    print(f"wrote {RESULTS / 'framework_evaluation.json'}")


if __name__ == "__main__":
    main()
