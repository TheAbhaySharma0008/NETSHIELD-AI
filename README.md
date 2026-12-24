# NetShield AI

**An Event-Driven Agentic Framework for Correlated Cybersecurity Incident Investigation and Policy-Constrained Response**

Abhay Sharma · Department of Computer Science and Engineering, Graphic Era Deemed to be University, Dehradun

NetShield AI turns network traffic into scored, explainable security incidents. Rule-based and machine-learning detections become one canonical `SecurityEvent`; related events are correlated into incidents; every incident gets a 0–100 risk score; an agent investigates through read-only tools and recommends a response; and deterministic policy plus a human decide what is approved. Every decision is audited.

- 📄 Paper: under review; not included in this repository.
- 🎬 5-minute walkthrough video: [`docs/NetShield_AI_Walkthrough_5min.mp4`](docs/NetShield_AI_Walkthrough_5min.mp4)

## What is new

1. **End-to-end integration** – rule + ML detection, correlation, risk scoring, agent investigation and response recommendation in one event-driven pipeline.
2. **One event for rules and ML** – both kinds of detection share the `SecurityEvent` schema, so one correlation and risk path handles them.
3. **Agent controlled from outside** – every tool call passes a policy engine, and the framework (not the model) decides when a human must approve.
4. **Framework-level evaluation** – not only classifier accuracy: correlation quality, false alarms, risk determinism, policy correctness, and a replay of real benchmark flows through the running pipeline.

## Pipeline

```
observation → detection (port-scan rule, brute-force rule, Decision Tree)
            → SecurityEvent → correlation (6 deterministic rules)
            → incident (≥ 3 events) → risk score (9 weighted factors)
            → agent investigation (read-only tools) → policy → human approval → audit log
```

## Run it (Windows)

1. Install **Python 3.11** (3.13 cannot install the pinned packages). Node.js is not needed; the dashboard is pre-built in `frontend/dist`.
2. Double-click **`START_NETSHIELD.bat`**. The first run creates a virtual environment, installs packages, sets up the database and the default login, starts the backend and opens <http://127.0.0.1:8000/>.
3. Log in with the default demo account **admin / ChangeMe123!** (change it for anything beyond a local demo).

Configuration lives in `.env`, created from `.env.example` on first run. Never commit `.env`.

### Demo in the dashboard

Attack Simulator → *Run port scan* or *Multi-stage* → open the incident (risk factors, events, timeline, evidence) → *Investigate with Agent* → Approvals → Audit Log.
*Replay real FTP/SSH brute force* sends held-out CICIDS2018 flows (`ai/dataset/demo_test_flows.csv`) to the Decision Tree. Give each attack its own target IP to keep the incidents separate.

### Live capture (optional)

Install [Npcap](https://npcap.com), run `venv\Scripts\python.exe scripts\list_interfaces.py`, put your adapter name after `CAPTURE_INTERFACE=` in `START_LIVE_CAPTURE.bat`, and run it as administrator. Then scan **a device you own**:
`venv\Scripts\python.exe scripts\scapy_port_scan_demo.py --target <your-router-ip>`.

### Real LLM agent (optional)

The default agent is a deterministic mock provider (no API key). To try the Claude agent, add `ANTHROPIC_API_KEY=...` to `.env` and run `RUN_LLM_EVAL.bat`. This agent is implemented but was not evaluated in the paper.

## Project structure

```
backend/app/
  capture/       Scapy packet capture
  detection/     detectors + detection engine (the pipeline chain)
  correlation/   correlation rules and groups
  incidents/     incident formation
  risk/          weighted, explainable risk engine
  agents/        mock + Anthropic providers, read-only tools, tool policy engine
  ml/            Decision Tree loading and inference
  database/      SQLAlchemy models and repositories
  api/routes/    FastAPI endpoints (JWT + role-based access control)
  core/          security, permissions, logging
frontend/        React + Vite + Tailwind dashboard (built copy in dist/)
ai/models/       trained models (decision_tree/ is the paper's model)
experiments/     evaluation scripts and results/*.json
tests/           unit, API, security and integration tests
```

## Results

| Evaluation | Result |
|---|---|
| Offline ML, CICIDS2018 one-day subset, 209,715 test samples | Decision Tree 99.9952% accuracy (10 errors); Random Forest 99.9948%; Logistic Regression 99.9733% |
| Framework, synthetic scenarios (16 attackers, 50 benign hosts, 5 seeds) | every attack stage detected; homogeneity 1.000; no incident mixed two attackers |
| Port-scan threshold 1 port vs 10 ports | 100% vs 71.25% of attackers escalated; 100% vs 0% of benign hosts flagged |
| Policy enforcement | 112/112 access-control and tool-authorisation decisions correct; no recommendation approved without a human |
| Decision Tree inside the running pipeline (4,195 held-out flows) | 1,529/1,529 attack flows and 0/2,666 benign flows flagged; one incident per attack session |

The ML results use a random split of one day of data without duplicate removal, the framework scenarios are synthetic, and the evaluated agent is the mock provider; see the paper's limitations.

## Reproducing the experiments

The raw dataset is not included (358 MB). Download `02-14-2018.csv` from the CSE-CIC-IDS2018 dataset (Canadian Institute for Cybersecurity) into `ai/dataset/`, then:

```powershell
venv\Scripts\python.exe experiments\run_model_comparison.py      # offline ML comparison
venv\Scripts\python.exe experiments\run_framework_evaluation.py  # framework evaluation
venv\Scripts\python.exe experiments\run_ml_pipeline_replay.py    # replay through the pipeline
```

Results are written to `experiments/results/`. The pipeline now re-assesses an incident's risk every time events are added; the timing figures in the paper were measured before that change, so re-run the evaluations if you need timings for this version. Detection, correlation, risk-score and policy results are unaffected.

## Tests

```powershell
venv\Scripts\python.exe scripts\setup_db.py   # once, if START_NETSHIELD.bat has not been run yet
venv\Scripts\python.exe -m pytest -q
```

127 of 136 tests pass; the 9 failures expect older behaviour or need packet-capture access.
