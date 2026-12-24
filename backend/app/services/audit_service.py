"""Audit logging service."""
from backend.app.domain.audit.models import AuditLog, ActorType, AuditOutcome
class AuditService:
    def __init__(self,repository=None): self.repository=repository
    def log(self,actor_user_id=None,actor_type=ActorType.SYSTEM,actor_username=None,action="",resource_type="",resource_id=None,outcome=AuditOutcome.SUCCESS,source_ip=None,request_id=None,details=None):
        if isinstance(actor_type,str):
            try:
                actor_type=ActorType(actor_type.upper())
            except ValueError:
                actor_type=ActorType.SYSTEM
        if isinstance(outcome,str):
            try:
                outcome=AuditOutcome(outcome.upper())
            except ValueError:
                outcome=AuditOutcome.FAILURE if outcome.upper() in ("FAILURE", "FAILED", "ERROR", "DENIED") else AuditOutcome.SUCCESS
        log=AuditLog(actor_user_id=actor_user_id,actor_type=actor_type,actor_username=actor_username,action=action,resource_type=resource_type,resource_id=resource_id,outcome=outcome,source_ip=source_ip,request_id=request_id,details=details or {})
        if self.repository: self.repository.save(log)
        return log
