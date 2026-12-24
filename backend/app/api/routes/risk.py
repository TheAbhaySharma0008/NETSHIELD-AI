"""Risk API routes."""
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from backend.app.database.session import get_db
from backend.app.database.repositories.risk_repository import RiskRepository
from backend.app.database.repositories.incident_repository import IncidentRepository
from backend.app.database.repositories.security_event_repository import SecurityEventRepository
from backend.app.risk.service import RiskService
from backend.app.api.dependencies.auth import require_risk_read, require_risk_calculate
router=APIRouter()
def get_risk_service(db:Session=Depends(get_db)):
    return RiskService(risk_repository=RiskRepository(db),incident_repository=IncidentRepository(db),event_repository=SecurityEventRepository(db))
@router.get("/risk/{incident_id}")
async def get_risk(incident_id:str, _:object=Depends(require_risk_read), service:RiskService=Depends(get_risk_service)):
    r=service.get_risk(incident_id)
    if not r: raise HTTPException(status_code=404,detail="Risk assessment not found")
    return r.to_dict()
@router.get("/risk/{incident_id}/history")
async def get_risk_history(incident_id:str,limit:int=50,_:object=Depends(require_risk_read),service:RiskService=Depends(get_risk_service)):
    return {"incident_id":incident_id,"history":[r.to_dict() for r in service.get_risk_history(incident_id,min(limit,100))]}
@router.post("/risk/{incident_id}/calculate")
async def calculate_risk(incident_id:str,_:object=Depends(require_risk_calculate),service:RiskService=Depends(get_risk_service)):
    r=service.calculate_risk(incident_id,force=True)
    if not r: raise HTTPException(status_code=404,detail="Incident not found")
    return r.to_dict()


@router.get("/risk-summary")
async def get_risk_summary(limit: int = 50, _: object = Depends(require_risk_read), db: Session = Depends(get_db)):
    """Summary of stored risk assessments for the Risk Analytics page.

    Read-only: uses the latest stored assessment per incident and recalculates
    nothing. Factor values are average contributions (points out of 100).
    """
    from collections import defaultdict
    from backend.app.database.models.risk import RiskAssessmentModel
    from backend.app.database.models.incident import IncidentModel

    rows = (
        db.query(RiskAssessmentModel)
        .filter(RiskAssessmentModel.deleted_at.is_(None))
        .order_by(RiskAssessmentModel.calculated_at.desc())
        .all()
    )
    latest = {}
    for r in rows:
        latest.setdefault(r.incident_id, r)
    items = list(latest.values())

    public_ids = {}
    if items:
        keys = [r.incident_id for r in items]
        for inc in db.query(IncidentModel).filter(
            (IncidentModel.id.in_(keys)) | (IncidentModel.incident_id.in_(keys))
        ):
            public_ids[inc.id] = inc.incident_id
            public_ids[inc.incident_id] = inc.incident_id

    levels = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    factor_sum = defaultdict(float)
    for r in items:
        levels[str(r.risk_level).upper()] = levels.get(str(r.risk_level).upper(), 0) + 1
        for f in r.factors or []:
            factor_sum[f.get("reason_code", "OTHER")] += float(f.get("contribution") or 0)
    n = len(items)
    return {
        "assessed_incidents": n,
        "average_score": round(sum(float(r.risk_score) for r in items) / n, 2) if n else 0.0,
        "max_score": round(max((float(r.risk_score) for r in items), default=0.0), 2),
        "levels": levels,
        "factors": sorted(
            ({"reason_code": k, "average_contribution": round(v / n, 2)} for k, v in factor_sum.items()),
            key=lambda x: -x["average_contribution"],
        ),
        "recent": [
            {
                "incident_id": public_ids.get(r.incident_id, r.incident_id),
                "risk_score": round(float(r.risk_score), 2),
                "risk_level": r.risk_level,
                "confidence": r.confidence,
                "calculated_at": r.calculated_at.isoformat() if r.calculated_at else None,
            }
            for r in items[: max(1, min(limit, 200))]
        ],
    }
