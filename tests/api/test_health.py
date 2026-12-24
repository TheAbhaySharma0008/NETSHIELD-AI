"""Tests for health check endpoint."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from backend.app.main import create_app
from backend.app.database.session import get_db
from backend.app.config import get_settings


class TestHealthEndpoint:
    """Test health check endpoint."""

    def test_health_endpoint_success(self, client):
        """Test successful health check."""
        response = client.get("/api/v1/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["service"] == "netshield-ai"
        assert data["version"] == "0.1.0"

    def test_health_endpoint_response_schema(self, client):
        """Test health endpoint response schema."""
        response = client.get("/api/v1/health")
        data = response.json()
        assert set(data.keys()) == {"status", "service", "version"}
        assert isinstance(data["status"], str)
        assert isinstance(data["service"], str)
        assert isinstance(data["version"], str)
        assert data["status"] in {"ok", "degraded", "unavailable"}

    def test_health_endpoint_cors_headers(self, client):
        """Test CORS headers on health endpoint."""
        response = client.get(
            "/api/v1/health",
            headers={"Origin": "http://localhost:3000"},
        )
        # In development, CORS should allow localhost:3000
        settings = get_settings()
        if settings.APP_ENV == "development":
            assert response.headers.get("access-control-allow-origin") == "http://localhost:3000"

    def test_health_endpoint_method_not_allowed(self, client):
        """Test health endpoint rejects non-GET methods."""
        methods = ["POST", "PUT", "DELETE", "PATCH"]
        for method in methods:
            response = client.request(method, "/api/v1/health")
            assert response.status_code == 405

    def test_health_endpoint_database_connection_failure(self, client, monkeypatch):
        """Test health endpoint handles database connection failure."""
        def mock_get_db():
            raise Exception("Database connection failed")
            yield

        # Override the dependency to simulate DB failure
        app = create_app()
        app.dependency_overrides[get_db] = mock_get_db

        test_client = TestClient(app)
        response = test_client.get("/api/v1/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "degraded"

        # Clean up
        app.dependency_overrides.clear()
