"""Base database model configuration."""
from sqlalchemy import Column, DateTime, String, func
from sqlalchemy.orm import declarative_base, declared_attr

Base = declarative_base()

class TimestampMixin:
    @declared_attr
    def created_at(cls):
        return Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    @declared_attr
    def updated_at(cls):
        return Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

class BaseModel(Base, TimestampMixin):
    __abstract__ = True
    id = Column(String(36), primary_key=True, nullable=False)
    deleted_at = Column(DateTime(timezone=True), nullable=True)
    def __repr__(self):
        return f"<{self.__class__.__name__} id={self.id}>"
