"""Database session management."""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from backend.app.config import get_settings
from backend.app.database.models.base import Base
# Import ORM models so SQLAlchemy registers every table in Base.metadata.
import backend.app.database.models  # noqa: F401

settings = get_settings()


def _create_engine():
    """Create database engine with appropriate configuration."""
    connect_args = {}
    
    # SQLite-specific configuration
    if settings.DATABASE_URL.startswith("sqlite"):
        connect_args["check_same_thread"] = False
    
    # PostgreSQL-specific configuration
    pool_kwargs = {}
    if settings.DATABASE_URL.startswith("postgresql"):
        pool_kwargs = {
            "pool_size": settings.DATABASE_POOL_SIZE,
            "max_overflow": settings.DATABASE_MAX_OVERFLOW,
            "pool_pre_ping": True,
        }
    
    return create_engine(
        settings.DATABASE_URL,
        echo=settings.DATABASE_ECHO,
        connect_args=connect_args,
        **pool_kwargs,
    )


# Create engine with appropriate configuration
engine = _create_engine()

# Create session factory
SessionLocal = sessionmaker(
    bind=engine,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
)


def get_db() -> Session:
    """
    Get a database session as a FastAPI dependency.
    
    This is the authoritative session provider for the application.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Initialize database tables (for development only)."""
    Base.metadata.create_all(bind=engine)
