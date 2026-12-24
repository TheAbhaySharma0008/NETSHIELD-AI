"""Agent persistence repository."""
class AgentRepository:
    def __init__(self,session): self.session=session
    def save(self,execution):
        from backend.app.database.models.agent import AgentExecutionModel
        model=AgentExecutionModel.from_domain(execution); self.session.merge(model); self.session.commit(); return execution  # merge: insert or update
    def get_by_id(self,execution_id):
        from backend.app.database.models.agent import AgentExecutionModel
        m=self.session.query(AgentExecutionModel).filter_by(execution_id=execution_id).first()
        return m.to_domain() if m else None
    def list_executions(self,user_id=None,limit=50,offset=0):
        from backend.app.database.models.agent import AgentExecutionModel
        q=self.session.query(AgentExecutionModel)
        if user_id: q=q.filter_by(requesting_user_id=user_id)
        total=q.count(); rows=q.order_by(AgentExecutionModel.created_at.desc()).limit(min(limit,100)).offset(offset).all()
        return [r.to_domain() for r in rows], total
