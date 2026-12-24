"""Pytest configuration and fixtures."""

import pytest
from typing import Generator
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from datetime import datetime, timedelta, timezone

from backend.app.main import create_app
from backend.app.config import Settings, get_settings
from backend.app.database.models.base import Base
from backend.app.database.session import SessionLocal, get_db
from backend.app.domain.users.models import User
from backend.app.core.permissions import Role
from jose import jwt


@pytest.fixture(scope="session")
def app_settings() -> Settings:
    """Get test settings."""
    settings = get_settings()
    # Override for testing
    settings.DATABASE_URL = "sqlite:///:memory:"
    settings.DATABASE_ECHO = False
    settings.DEBUG = True
    settings.APP_ENV = "testing"
    return settings


@pytest.fixture(scope="function")
def test_engine(app_settings: Settings):
    """Create test database engine."""
    from sqlalchemy.pool import StaticPool
    # One shared connection: with sqlite in-memory, each new connection would
    # otherwise get its own empty database ("no such table" errors).
    engine = create_engine(
        app_settings.DATABASE_URL,
        echo=False,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)


def _seed_token_users(session):
    """Create the users that the admin/analyst/service token fixtures refer to."""
    from backend.app.database.repositories.user_repository import UserRepository
    from backend.app.domain.users.models import User

    repo = UserRepository(session)
    for user_id, username, role in (
        ("test-admin-id", "test_admin", Role.ADMINISTRATOR),
        ("test-analyst-id", "test_analyst", Role.ANALYST),
        ("test-service-id", "test_service", Role.SERVICE),
    ):
        if repo.get_by_username(username):
            continue
        user = User(username=username, email=f"{username}@example.com",
                    password_hash="not-used", role=role)
        user.id = user_id
        repo.save(user)
    session.commit()


@pytest.fixture(scope="function")
def db_session(test_engine) -> Generator[Session, None, None]:
    """Get database session for testing."""
    SessionLocal = sessionmaker(bind=test_engine, autocommit=False, autoflush=False)
    session = SessionLocal()
    _seed_token_users(session)
    yield session
    session.rollback()
    session.close()


@pytest.fixture(scope="function")
def client(db_session) -> Generator[TestClient, None, None]:
    """Get FastAPI test client."""
    app = create_app()
    
    # Override dependency to use test session
    def override_get_db():
        yield db_session
    
    app.dependency_overrides[get_db] = override_get_db
    
    with TestClient(app) as test_client:
        yield test_client
    
    app.dependency_overrides.clear()


@pytest.fixture(scope="function")
def sample_event_data():
    """Sample event data for testing."""
    return {
        "event_type": "PORT_SCAN",
        "detector_name": "test_detector",
        "detection_method": "RULE",
        "severity": "HIGH",
        "confidence": 0.94,
        "source_ip": "192.168.1.10",
        "destination_ip": "192.168.1.20",
        "source_port": 43210,
        "destination_port": 22,
        "protocol": "TCP",
        "attack_category": "RECONNAISSANCE",
        "description": "Multiple destination ports targeted by a single source",
        "evidence": {
            "packet_count": 100,
            "unique_ports": 25,
        },
        "sensor_id": "sensor-001",
        "detector_version": "1.0",
    }


@pytest.fixture(scope="function")
def health_response_schema():
    """Health response example for validation."""
    return {
        "status": "ok",
        "service": "netshield-ai",
        "version": "0.1.0",
    }


@pytest.fixture(scope="function")
def admin_token(app_settings: Settings):
    """Generate a valid admin token for testing."""
    settings = get_settings()
    expire = datetime.now(timezone.utc) + timedelta(minutes=30)
    payload = {
        "sub": "test-admin-id",
        "username": "test_admin",
        "role": Role.ADMINISTRATOR.value,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "iss": settings.AUTH_ISSUER,
        "aud": settings.AUTH_AUDIENCE,
    }
    token = jwt.encode(
        payload,
        settings.SECRET_KEY,
        algorithm=settings.AUTH_ALGORITHM,
    )
    return token


@pytest.fixture(scope="function")
def analyst_token(app_settings: Settings):
    """Generate a valid analyst token for testing."""
    settings = get_settings()
    expire = datetime.now(timezone.utc) + timedelta(minutes=30)
    payload = {
        "sub": "test-analyst-id",
        "username": "test_analyst",
        "role": Role.ANALYST.value,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "iss": settings.AUTH_ISSUER,
        "aud": settings.AUTH_AUDIENCE,
    }
    token = jwt.encode(
        payload,
        settings.SECRET_KEY,
        algorithm=settings.AUTH_ALGORITHM,
    )
    return token


@pytest.fixture(scope="function")
def service_token(app_settings: Settings):
    """Generate a valid service account token for testing."""
    settings = get_settings()
    expire = datetime.now(timezone.utc) + timedelta(minutes=30)
    payload = {
        "sub": "test-service-id",
        "username": "test_service",
        "role": Role.SERVICE.value,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "iss": settings.AUTH_ISSUER,
        "aud": settings.AUTH_AUDIENCE,
    }
    token = jwt.encode(
        payload,
        settings.SECRET_KEY,
        algorithm=settings.AUTH_ALGORITHM,
    )
    return token
