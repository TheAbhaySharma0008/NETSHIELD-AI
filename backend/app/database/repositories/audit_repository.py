"""Audit log repository."""
from datetime import datetime
from backend.app.database.models.audit_log import AuditLogModel
from backend.app.domain.audit.models import AuditLog, ActorType, AuditOutcome
class AuditRepository:
    def __init__(self,session): self.session=session
    def save(self,log):
        self.session.add(AuditLogModel.from_domain(log)); self.session.commit(); return log
    def get_by_id(self,log_id):
        m=self.session.query(AuditLogModel).filter_by(id=log_id).first(); return m.to_domain() if m else None
    def list_logs(self,limit=100,offset=0,actor_user_id=None,action=None,resource_type=None,resource_id=None,outcome=None,start_time=None,end_time=None):
        q=self.session.query(AuditLogModel)
        if actor_user_id:q=q.filter_by(actor_user_id=actor_user_id)
        if action:q=q.filter(AuditLogModel.action==action)
        if resource_type:q=q.filter(AuditLogModel.resource_type==resource_type)
        if resource_id:q=q.filter(AuditLogModel.resource_id==resource_id)
        if outcome:q=q.filter(AuditLogModel.outcome==outcome.value)
        total=q.count(); rows=q.order_by(AuditLogModel.timestamp.desc()).limit(min(limit,500)).offset(offset).all()
        return [r.to_domain() for r in rows],total
