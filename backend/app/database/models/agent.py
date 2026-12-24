"""Agent persistence models."""
from sqlalchemy import Column,String,DateTime,JSON,Text
from sqlalchemy.dialects.postgresql import JSONB
from backend.app.database.models.base import BaseModel
class AgentModel(BaseModel):
    __tablename__="agents"
    agent_id=Column(String(36),unique=True,index=True,nullable=False)
    name=Column(String(255),nullable=False)
    description=Column(Text,nullable=True)
    version=Column(String(50),nullable=False)
    status=Column(String(50),nullable=False)
class AgentExecutionModel(BaseModel):
    __tablename__="agent_executions"
    execution_id=Column(String(36),unique=True,index=True,nullable=False)
    agent_id=Column(String(36),nullable=False)
    requesting_user_id=Column(String(36),nullable=False,index=True)
    purpose=Column(String(255),nullable=False)
    status=Column(String(50),nullable=False)
    started_at=Column(DateTime(timezone=True),nullable=True)
    completed_at=Column(DateTime(timezone=True),nullable=True)
    input_summary=Column(Text,nullable=True)
    output_summary=Column(Text,nullable=True)
    error=Column(Text,nullable=True)
    metadata_json = Column(JSON().with_variant(JSONB,"postgresql"),nullable=True)
    @classmethod
    def from_domain(cls,e):
        return cls(id=e.execution_id,execution_id=e.execution_id,agent_id=e.agent_id,requesting_user_id=e.requesting_user_id,purpose=e.purpose,status=e.status.value,created_at=e.created_at,started_at=e.started_at,completed_at=e.completed_at,input_summary=e.input_summary,output_summary=e.output_summary,error=e.error,metadata_json=e.metadata)
    def to_domain(self):
        from backend.app.agents.models import AgentExecution
        from backend.app.agents.enums import AgentExecutionStatus
        return AgentExecution(execution_id=self.execution_id,agent_id=self.agent_id,requesting_user_id=self.requesting_user_id,purpose=self.purpose,status=AgentExecutionStatus(self.status),created_at=self.created_at,started_at=self.started_at,completed_at=self.completed_at,input_summary=self.input_summary,output_summary=self.output_summary,error=self.error,metadata=self.metadata_json or {})
