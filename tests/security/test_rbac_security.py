"""Security tests for RBAC."""

import pytest
from fastapi.testclient import TestClient

from backend.app.core.permissions import Permission, Role, has_permission


class TestRBACSecurity:
    """Security tests for RBAC."""

    def test_analyst_cannot_admin(self, client, analyst_token):
        """Test that analysts cannot perform admin operations."""
        # Try to list audit logs
        response = client.get(
            "/api/v1/audit",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert response.status_code == 403  # AUDIT_READ not granted to analysts

    def test_admin_can_audit(self, client, admin_token):
        """Test that admins can access audit logs."""
        response = client.get(
            "/api/v1/audit",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 200

    def test_service_account_limited(self, client, service_token):
        """Test that service accounts have limited permissions."""
        # Service should be able to read events
        response = client.get(
            "/api/v1/events",
            headers={"Authorization": f"Bearer {service_token}"},
        )
        assert response.status_code == 200
        
        # Service should not be able to change users
        response = client.post(
            "/api/v1/users",
            headers={"Authorization": f"Bearer {service_token}"},
            json={
                "username": "newuser",
                "email": "new@test.com",
                "password": "Password123!",
            },
        )
        assert response.status_code == 403

    def test_permission_denied_response(self, client, analyst_token):
        """Test that permission denied returns proper response."""
        response = client.get(
            "/api/v1/audit",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert response.status_code == 403
        assert "permission" in response.json().get("detail", "").lower()

    def test_client_cannot_claim_role(self, client, analyst_token):
        """Test that clients cannot claim arbitrary roles."""
        # The role comes from the token, not from the request
        # Attempt to override with request body should not work
        response = client.post(
            "/api/v1/users",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={
                "username": "hacker",
                "email": "hacker@test.com",
                "password": "Password123!",
                "role": "ADMINISTRATOR",  # Attempted role escalation
            },
        )
        # Should be forbidden because ANALYST doesn't have USER_CREATE
        assert response.status_code == 403
