#!/usr/bin/env python3
"""Walk through the NetShield AI pipeline via its REST API and print a readable transcript.

Usage: python api_demo.py [base_url]   (default http://127.0.0.1:8000/api/v1)
"""
import json
import sys
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000/api/v1"
TOKEN = None


def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if TOKEN:
        req.add_header("Authorization", f"Bearer {TOKEN}")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def step(title):
    print(f"\n=== {title} ===")


step("1. Health check")
print(call("GET", "/health"))

step("2. Log in as admin")
code, d = call("POST", "/auth/login", {"username": "admin", "password": "ChangeMe123!"})
TOKEN = d.get("access_token")
print("HTTP", code, "| token received:", bool(TOKEN))

step("3. Detectors registered at start-up")
_, d = call("GET", "/detectors")
for det in d["items"]:
    print(f"- {det['name']} (window {det.get('time_window_seconds')} s)")

step("4. Incidents (most recent)")
_, d = call("GET", "/incidents?limit=50")
items = d["items"]
items = items[:5]
for i in items:
    print(f"- {i['incident_id'][:8]}  {i.get('incident_type')}  severity={i['severity']}  status={i['status']}  events={len(i.get('event_ids') or [])}")
inc = items[0]["incident_id"]

step(f"5. Events correlated into incident {inc[:8]}")
_, d = call("GET", f"/incidents/{inc}/events")
evs = d if isinstance(d, list) else (d.get("items") or d.get("events") or [])
for e in (evs or [])[:5]:
    print(f"- {e.get('event_type')}  {e.get('source_ip')} -> {e.get('destination_ip')}:{e.get('destination_port')}  detector={e.get('detector')}  confidence={e.get('confidence')}")

step("6. Risk assessment (calculated now by the risk engine)")
code, r = call("POST", f"/risk/{inc}/calculate")
if code == 200:
    print(f"score={r.get('risk_score')}  level={r.get('risk_level')}  confidence={r.get('confidence')}")
    print("reasons:", r.get("reason_codes"))
else:
    print("HTTP", code, r)

step("7. Agent investigation (mock provider)")
code, a = call("POST", "/agents/investigate", {"purpose": "investigate_incident", "incident_id": inc})
print("HTTP", code, "|", a.get("status"), "|", a.get("summary"))
print("tool calls:", len(a.get("tool_calls", [])), "| evidence items:", len(a.get("evidence", [])))
print("next steps:", a.get("recommended_next_steps"))

step("8. Pending response recommendations (human approval queue)")
_, d = call("GET", "/response-recommendations/pending")
pend = d["items"]
print("pending:", len(pend))
for p in pend[:3]:
    print(f"- {p['id'][:8]}  action={p.get('recommendation_type') or p.get('action')}  severity={p.get('severity')}  requires_approval={p.get('requires_human_approval')}")

step("9. Human approval")
# The start-up check no longer approves anything itself, so the recommendation
# stays in the dashboard's Approvals page for a person to approve or reject.
print("Left pending: open Approvals in the dashboard to approve or reject.")

step("10. Audit log (latest entries)")
_, d = call("GET", "/audit?limit=5")
for e in d.get("items", [])[:5]:
    print(f"- {e.get('action')}  outcome={e.get('outcome')}  actor={e.get('actor_username') or e.get('actor_user_id') or e.get('actor_type')}")

step("Token for the API docs page (http://127.0.0.1:8000/docs -> Authorize)")
print(TOKEN)
