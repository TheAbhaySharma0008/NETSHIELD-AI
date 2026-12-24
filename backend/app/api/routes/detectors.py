from fastapi import APIRouter,Depends
from backend.app.api.dependencies.auth import require_authenticated_user
from backend.app.domain.users.models import User
from backend.app.detection.registry import DetectorRegistry
router=APIRouter()
@router.get("/detectors")
async def list_detectors(_:User=Depends(require_authenticated_user)):
    return {"items":DetectorRegistry().get_metadata()}
