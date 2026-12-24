"""Tests for Anthropic provider."""

import pytest
from unittest.mock import AsyncMock, patch, Mock
import asyncio

from backend.app.agents.providers.anthropic_provider import AnthropicProvider
from backend.app.agents.models import AgentRequest


class TestAnthropicProvider:
    """Test Anthropic provider."""

    def test_init(self):
        """Test provider initialization."""
        provider = AnthropicProvider(
            api_key="test-key",
            model="claude-3",
            max_tokens=1000,
        )
        assert provider.model == "claude-3"
        assert provider.max_tokens == 1000
        assert provider.api_key == "test-key"

    def test_validate_request_valid(self):
        """Test valid request validation."""
        provider = AnthropicProvider(api_key="test-key")
        request = AgentRequest(
            purpose="investigate_incident",
            user_id="user-123",
        )
        assert provider.validate_request(request) is None

    @pytest.mark.asyncio
    @patch("backend.app.agents.providers.anthropic_provider.AsyncAnthropic")
    async def test_execute_success(self, mock_client):
        """Test successful execution."""
        # Setup mock
        mock_response = Mock()
        mock_response.content = [
            Mock(type="text", text="Test response"),
        ]
        mock_client.return_value.messages.create = AsyncMock(
            return_value=mock_response
        )

        provider = AnthropicProvider(api_key="test-key")
        request = AgentRequest(
            purpose="summarize",
            user_id="user-123",
        )

        response = await provider.execute(request)
        assert response.status == "COMPLETED"
        assert "Test response" in response.summary

    @pytest.mark.asyncio
    @patch("backend.app.agents.providers.anthropic_provider.AsyncAnthropic")
    async def test_execute_timeout(self, mock_client):
        """Test execution timeout."""
        mock_client.return_value.messages.create = AsyncMock(
            side_effect=TimeoutError()
        )

        provider = AnthropicProvider(api_key="test-key", timeout_seconds=1)
        request = AgentRequest(
            purpose="summarize",
            user_id="user-123",
        )

        response = await provider.execute(request)
        assert response.status == "TIMEOUT"
