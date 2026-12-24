"""Tests for provider factory."""

import pytest
from unittest.mock import patch

from backend.app.agents.provider_factory import ProviderFactory
from backend.app.agents.mock_provider import MockAgentProvider
from backend.app.agents.providers.openai_provider import OpenAIProvider
from backend.app.agents.providers.anthropic_provider import AnthropicProvider


class TestProviderFactory:
    """Test provider factory."""

    def test_create_mock_default(self):
        """Test creating mock provider by default."""
        with patch("backend.app.agents.provider_factory.get_settings") as mock_settings:
            mock_settings.return_value.LLM_PROVIDER = "mock"
            provider = ProviderFactory.create()
            assert isinstance(provider, MockAgentProvider)

    def test_create_mock_explicit(self):
        """Test creating mock provider explicitly."""
        provider = ProviderFactory.create("mock")
        assert isinstance(provider, MockAgentProvider)

    def test_create_openai_with_key(self):
        """Test creating OpenAI provider with API key."""
        with patch("backend.app.agents.provider_factory.get_settings") as mock_settings:
            mock_settings.return_value.LLM_PROVIDER = "openai"
            mock_settings.return_value.OPENAI_API_KEY = "test-key"
            mock_settings.return_value.OPENAI_MODEL = "gpt-4"
            provider = ProviderFactory.create("openai")
            assert isinstance(provider, OpenAIProvider)
            assert provider.api_key == "test-key"

    def test_create_openai_without_key_fallback(self):
        """Test fallback to mock when OpenAI key is missing."""
        with patch("backend.app.agents.provider_factory.get_settings") as mock_settings:
            mock_settings.return_value.LLM_PROVIDER = "openai"
            mock_settings.return_value.OPENAI_API_KEY = None
            provider = ProviderFactory.create("openai")
            assert isinstance(provider, MockAgentProvider)

    def test_create_anthropic_with_key(self):
        """Test creating Anthropic provider with API key."""
        with patch("backend.app.agents.provider_factory.get_settings") as mock_settings:
            mock_settings.return_value.LLM_PROVIDER = "anthropic"
            mock_settings.return_value.ANTHROPIC_API_KEY = "test-key"
            mock_settings.return_value.ANTHROPIC_MODEL = "claude-3"
            provider = ProviderFactory.create("anthropic")
            assert isinstance(provider, AnthropicProvider)
            assert provider.api_key == "test-key"

    def test_create_anthropic_without_key_fallback(self):
        """Test fallback to mock when Anthropic key is missing."""
        with patch("backend.app.agents.provider_factory.get_settings") as mock_settings:
            mock_settings.return_value.LLM_PROVIDER = "anthropic"
            mock_settings.return_value.ANTHROPIC_API_KEY = None
            provider = ProviderFactory.create("anthropic")
            assert isinstance(provider, MockAgentProvider)
