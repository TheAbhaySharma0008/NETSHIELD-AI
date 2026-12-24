"""Tests for OpenAI provider."""

import pytest
from unittest.mock import AsyncMock, patch, Mock
import asyncio

from backend.app.agents.providers.openai_provider import OpenAIProvider
from backend.app.agents.models import AgentRequest
from backend.app.agents.tools import ToolRegistry


class TestOpenAIProvider:
    """Test OpenAI provider."""

    def test_init(self):
        """Test provider initialization."""
        provider = OpenAIProvider(
            api_key="test-key",
            model="gpt-4",
            max_tokens=1000,
        )
        assert provider.model == "gpt-4"
        assert provider.max_tokens == 1000
        assert provider.api_key == "test-key"

    def test_validate_request_valid(self):
        """Test valid request validation."""
        provider = OpenAIProvider(api_key="test-key")
        request = AgentRequest(
            purpose="investigate_incident",
            user_id="user-123",
        )
        assert provider.validate_request(request) is None

    def test_validate_request_missing_purpose(self):
        """Test request with missing purpose."""
        provider = OpenAIProvider(api_key="test-key")
        request = AgentRequest(user_id="user-123")
        assert "Purpose is required" in provider.validate_request(request)

    def test_validate_request_missing_user_id(self):
        """Test request with missing user ID."""
        provider = OpenAIProvider(api_key="test-key")
        request = AgentRequest(purpose="test")
        assert "User ID is required" in provider.validate_request(request)

    def test_get_capabilities(self):
        """Test capability list."""
        provider = OpenAIProvider(api_key="test-key")
        capabilities = provider.get_available_capabilities()
        assert "investigate_incident" in capabilities
        assert "search_events" in capabilities

    @pytest.mark.asyncio
    @patch("backend.app.agents.providers.openai_provider.AsyncOpenAI")
    async def test_execute_success(self, mock_client):
        """Test successful execution."""
        # Setup mock
        mock_response = Mock()
        mock_response.choices = [
            Mock(
                message=Mock(
                    content="Test response",
                    tool_calls=[],
                )
            )
        ]
        mock_client.return_value.chat.completions.create = AsyncMock(
            return_value=mock_response
        )

        provider = OpenAIProvider(api_key="test-key")
        request = AgentRequest(
            purpose="summarize",
            user_id="user-123",
            context={"test": "data"},
        )

        response = await provider.execute(request)
        assert response.status == "COMPLETED"
        assert "Test response" in response.summary

    @pytest.mark.asyncio
    @patch("backend.app.agents.providers.openai_provider.AsyncOpenAI")
    async def test_execute_timeout(self, mock_client):
        """Test execution timeout."""
        mock_client.return_value.chat.completions.create = AsyncMock(
            side_effect=TimeoutError()
        )

        provider = OpenAIProvider(api_key="test-key", timeout_seconds=1)
        request = AgentRequest(
            purpose="summarize",
            user_id="user-123",
        )

        response = await provider.execute(request)
        assert response.status == "TIMEOUT"

    @pytest.mark.asyncio
    @patch("backend.app.agents.providers.openai_provider.AsyncOpenAI")
    async def test_execute_api_error(self, mock_client):
        """Test API error handling."""
        mock_client.return_value.chat.completions.create = AsyncMock(
            side_effect=Exception("API error")
        )

        provider = OpenAIProvider(api_key="test-key")
        request = AgentRequest(
            purpose="summarize",
            user_id="user-123",
        )

        response = await provider.execute(request)
        assert response.status == "FAILED"
        assert "API error" in response.summary
