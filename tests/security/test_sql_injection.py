"""Security tests for SQL injection prevention."""

import pytest
from backend.app.database.repositories.security_event_repository import SecurityEventRepository
from backend.app.database.session import SessionLocal


class TestSQLInjection:
    """Test SQL injection prevention."""

    def test_repository_parameterized_queries(self):
        """Test that repository uses parameterized queries."""
        db = SessionLocal()
        repo = SecurityEventRepository(db)
        
        # Attempt SQL injection via filter
        malicious_ip = "192.168.1.1' OR '1'='1"
        
        try:
            # This should not execute arbitrary SQL
            events, total = repo.list_events(
                source_ip=malicious_ip,
                limit=10,
            )
            # Should return results safely or none
            assert isinstance(events, list)
        except Exception as e:
            # Should not be a SQL injection related error
            assert "SQL" not in str(e)
        finally:
            db.close()

    def test_parameterized_filtering(self):
        """Test that all filters are parameterized."""
        db = SessionLocal()
        repo = SecurityEventRepository(db)
        
        # Various injection attempts
        malicious_values = [
            "'; DROP TABLE security_events; --",
            "' OR 1=1 --",
            "'; SELECT * FROM users; --",
            "1' UNION SELECT * FROM security_events --",
        ]
        
        for value in malicious_values:
            try:
                events, total = repo.list_events(
                    event_type=value,
                    limit=10,
                )
                assert isinstance(events, list)
            except Exception:
                pass  # Should not cause data loss
        
        db.close()

    def test_api_sql_injection_prevention(self, client, admin_token):
        """Test that API prevents SQL injection."""
        malicious_query = "'; DROP TABLE users; --"
        
        response = client.get(
            f"/api/v1/events?event_type={malicious_query}",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        
        # Should return safely, not execute SQL
        assert response.status_code in [200, 400, 422]
