"""Response recommendation API schemas."""

from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field


class ResponseRecommendationResponse(BaseModel):
    """Response recommendation."""
    
    id: str
    incident_id: Optional[str]
    execution_id: Optional[str]
    action: str
    reason: str
    severity: str
    confidence: float
    requires_human_approval: bool
    policy_status: str
    approval_status: str
    metadata: Optional[Dict[str, Any]]
    created_at: Optional[datetime]
    reviewed_at: Optional[datetime]
    reviewed_by: Optional[str]
    review_notes: Optional[str]


class ResponseRecommendationListResponse(BaseModel):
    """List of response recommendations."""
    
    items: List[ResponseRecommendationResponse]
    total: int


class ApprovalRequest(BaseModel):
    """Request to approve/reject a recommendation."""
    
    decision: str = Field(..., description="Decision: APPROVED or REJECTED")
    notes: Optional[str] = Field(None, description="Optional review notes")


class ApprovalResponse(BaseModel):
    """Response to approval/rejection."""
    
    id: str
    approval_status: str
    reviewed_at: Optional[datetime]
    reviewed_by: str
    review_notes: Optional[str]
