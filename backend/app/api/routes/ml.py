from fastapi import APIRouter,Depends
from backend.app.api.dependencies.auth import require_authenticated_user
from backend.app.domain.users.models import User
router=APIRouter()
@router.get("/ml/status")
async def ml_status(_:User=Depends(require_authenticated_user)):
    try:
        from backend.app.ml.registry import MLRegistry
        svc=MLRegistry().get_default()
        return {"available": bool(svc), "status": svc.get_metadata() if svc else None}
    except Exception:
        return {"available":False,"status":None}
