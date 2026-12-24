"""Attack simulation for demos.

Feeds synthetic network observations into the running detection engine, so a
port scan or a brute-force login attempt goes through the real pipeline:
detection -> SecurityEvent -> correlation -> incident -> risk score. No packets
are sent anywhere; the observations exist only inside this application.

Live packet capture cannot show brute force (it never marks a login as failed),
so this is the way to demonstrate both detectors.

The "real_*_flows" options replay real CSE-CIC-IDS2018 flow records instead:
held-out test flows (never used to train the Decision Tree) from
ai/dataset/demo_test_flows.csv, made by scripts/ml/make_demo_flow_sample.py.
They carry the 78 CICFlowMeter features, so the ML detector classifies them.
The dataset has no IP addresses; the attacker defaults to the address CIC
publishes for that attack, and the flows keep their real spacing in time,
moved to the present.
"""

import csv
import json
from functools import lru_cache
from pathlib import Path

import random
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session
import ipaddress

from backend.app.api.dependencies.auth import require_permission
from backend.app.core.permissions import Permission
from backend.app.core.logging import get_logger
from backend.app.database.repositories.audit_repository import AuditRepository
from backend.app.database.repositories.incident_repository import IncidentRepository
from backend.app.database.repositories.risk_repository import RiskRepository
from backend.app.database.session import get_db
from backend.app.detection.models import NetworkObservation
from backend.app.domain.events.enums import Protocol
from backend.app.domain.users.models import User
from backend.app.services.audit_service import AuditService

logger = get_logger(__name__)
router = APIRouter()


REAL_FLOWS = {
    "real_ftp_flows": ("FTP-BruteForce", "18.221.219.4"),
    "real_ssh_flows": ("SSH-Bruteforce", "13.58.98.64"),
    "real_benign_flows": ("Benign", None),
}
_ROOT = Path(__file__).resolve().parents[4]


@lru_cache(maxsize=1)
def _demo_flows():
    """Held-out CICIDS2018 test flows, grouped by label, in time order."""
    path = _ROOT / "ai" / "dataset" / "demo_test_flows.csv"
    features_path = _ROOT / "ai" / "models" / "decision_tree" / "features.json"
    if not path.exists() or not features_path.exists():
        return {}
    names = json.loads(features_path.read_text())["feature_names"]
    out = {}
    with path.open(newline="") as f:
        for row in csv.DictReader(f):
            out.setdefault(row["Label"], []).append({
                "time": datetime.fromisoformat(row["Time"]).replace(tzinfo=timezone.utc),
                "dport": int(float(row["Dst Port"])),
                "proto": int(float(row["Protocol"])),
                "features": {n: float(row[n]) for n in names},
            })
    return out


class SimulateRequest(BaseModel):
    attack: Literal["port_scan", "brute_force", "real_ftp_flows", "real_ssh_flows", "real_benign_flows"]
    # Defaults to a random address in 203.0.113.0/24, a range reserved for
    # documentation, so a simulated attacker is never a real host.
    source_ip: Optional[str] = None
    target_ip: str = "10.0.0.10"
    intensity: int = Field(20, ge=3, le=200, description="Ports scanned, failed logins per username, or real flows replayed")

    @field_validator("source_ip", "target_ip")
    @classmethod
    def _valid_ip(cls, v):
        if v is not None:
            ipaddress.ip_address(v)
        return v


def _observations(req: SimulateRequest, source_ip: str):
    now = datetime.now(timezone.utc)
    if req.attack in REAL_FLOWS:
        label, _ = REAL_FLOWS[req.attack]
        flows = _demo_flows().get(label, [])[: req.intensity]
        if not flows:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                                "Real-flow sample not found (ai/dataset/demo_test_flows.csv)")
        start = flows[0]["time"]
        for i, fl in enumerate(flows):
            # Benign flows come from several internal hosts, attack flows from one attacker
            src = source_ip if label != "Benign" else f"172.31.66.{10 + i % 50}"
            yield NetworkObservation(
                source_ip=src, destination_ip=req.target_ip,
                source_port=40000 + i, destination_port=fl["dport"],
                protocol=Protocol.UDP if fl["proto"] == 17 else Protocol.TCP,
                timestamp=now + (fl["time"] - start),
                raw_metadata={"flow_features": fl["features"], "dataset_label": label},
            )
        return
    if req.attack == "port_scan":
        ports = random.sample(range(1, 10000), req.intensity)
        for i, port in enumerate(ports):
            yield NetworkObservation(
                source_ip=source_ip, destination_ip=req.target_ip,
                source_port=40000 + i, destination_port=port,
                protocol=Protocol.TCP, packet_size=60,
                timestamp=now + timedelta(milliseconds=50 * i),
            )
    else:
        # Failed SSH logins for three usernames: the detector raises one event
        # per (source, username, service), so three events form an incident.
        step = 0
        for username in ("root", "admin", "test"):
            for _ in range(max(req.intensity // 4, 5)):
                yield NetworkObservation(
                    source_ip=source_ip, destination_ip=req.target_ip,
                    source_port=50000 + step, destination_port=22,
                    protocol=Protocol.TCP, packet_size=120,
                    authentication_failed=True, username=username, service="ssh",
                    timestamp=now + timedelta(milliseconds=200 * step),
                )
                step += 1


@router.post("/simulate/attack")
async def simulate_attack(
    req: SimulateRequest,
    request: Request,
    user: User = Depends(require_permission(Permission.SYSTEM_ADMIN)),
    db: Session = Depends(get_db),
):
    """Run a simulated attack through the live pipeline (administrators only)."""
    from backend.app import lifespan

    engine = lifespan._detection_engine
    if engine is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Detection engine is not running")

    default_ip = REAL_FLOWS.get(req.attack, (None, None))[1]
    source_ip = req.source_ip or default_ip or f"203.0.113.{random.randint(2, 254)}"
    observations = 0
    detections = 0
    by_type: dict = {}
    by_detector: dict = {}
    ml_verdicts: dict = {}
    for obs in _observations(req, source_ip):
        observations += 1
        ml_flagged = False
        for r in engine.process_observation(obs):
            if r.detected:
                detections += 1
                key = getattr(r.event_type, "value", str(r.event_type))
                by_type[key] = by_type.get(key, 0) + 1
                by_detector[r.detector_name] = by_detector.get(r.detector_name, 0) + 1
                if r.detector_name == "ml_detector":
                    ml_flagged = True
                    pred = str(r.evidence.get("ml_prediction"))
                    ml_verdicts[pred] = ml_verdicts.get(pred, 0) + 1
        if req.attack in REAL_FLOWS and not ml_flagged:
            ml_verdicts["Benign"] = ml_verdicts.get("Benign", 0) + 1

    incidents = IncidentRepository(db).list_incidents(limit=5, source_ip=source_ip)["items"]
    incident = incidents[0] if incidents else None
    risk = None
    if incident:
        r = RiskRepository(db).get_latest_for_incident([incident["id"], incident["incident_id"]])
        if r:
            risk = {"risk_score": r["risk_score"], "risk_level": r["risk_level"]} if isinstance(r, dict) else {
                "risk_score": getattr(r, "risk_score", None), "risk_level": getattr(getattr(r, "risk_level", None), "value", getattr(r, "risk_level", None))}

    AuditService(AuditRepository(db)).log(
        actor_user_id=user.id, actor_type="USER", actor_username=user.username,
        action="simulation:attack", resource_type="simulation", resource_id=source_ip,
        outcome="SUCCESS", source_ip=request.client.host if request.client else None,
        details={"attack": req.attack, "target_ip": req.target_ip, "observations": observations, "detections": detections},
    )
    logger.info("Attack simulated", attack=req.attack, source_ip=source_ip, detections=detections)

    return {
        "attack": req.attack,
        "source_ip": source_ip,
        "target_ip": req.target_ip,
        "observations": observations,
        "events_created": detections,
        # Each login attempt is also a connection to a port, so with the
        # port-scan threshold at 1 port the port-scan detector fires as well.
        "events_by_type": by_type,
        "events_by_detector": by_detector,
        # Real-flow replays only: what the ML detector decided for each flow
        "ml_verdicts": ml_verdicts if req.attack in REAL_FLOWS else None,
        "dataset_label": REAL_FLOWS[req.attack][0] if req.attack in REAL_FLOWS else None,
        "incident_id": incident["incident_id"] if incident else None,
        "incident_title": incident["title"] if incident else None,
        "risk": risk,
    }
