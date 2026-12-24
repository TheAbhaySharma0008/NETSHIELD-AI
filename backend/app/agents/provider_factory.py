"""Provider factory for creating LLM providers."""

from typing import Optional

from backend.app.agents.providers.openai_provider import OpenAIProvider
from backend.app.agents.providers.anthropic_provider import AnthropicProvider
from backend.app.agents.mock_provider import MockAgentProvider
from backend.app.agents.provider import AgentProvider
from backend.app.config import get_settings
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class ProviderFactory:
    """Factory for creating agent providers."""

    @staticmethod
    def create(provider_type: Optional[str] = None) -> AgentProvider:
        """
        Create an agent provider based on configuration.
        
        Args:
            provider_type: Provider type override (openai, anthropic, mock)
            
        Returns:
            AgentProvider: Provider instance
        """
        settings = get_settings()
        provider = provider_type or getattr(settings, "LLM_PROVIDER", "mock")
        
        if provider == "openai":
            api_key = getattr(settings, "OPENAI_API_KEY", None)
            if not api_key:
                logger.warning("OPENAI_API_KEY not set, falling back to mock provider")
                return MockAgentProvider()
            
            return OpenAIProvider(
                api_key=api_key,
                model=getattr(settings, "OPENAI_MODEL", "gpt-4o-mini"),
                max_tokens=getattr(settings, "LLM_MAX_OUTPUT_TOKENS", 4096),
                temperature=getattr(settings, "LLM_TEMPERATURE", 0.7),
                timeout_seconds=getattr(settings, "LLM_TIMEOUT", 60),
                max_tool_calls=getattr(settings, "LLM_MAX_TOOL_CALLS", 10),
                organization=getattr(settings, "OPENAI_ORGANIZATION", None),
            )
        
        elif provider == "anthropic":
            api_key = getattr(settings, "ANTHROPIC_API_KEY", None)
            if not api_key:
                logger.warning("ANTHROPIC_API_KEY not set, falling back to mock provider")
                return MockAgentProvider()
            
            return AnthropicProvider(
                api_key=api_key,
                model=getattr(settings, "ANTHROPIC_MODEL", "claude-3-sonnet-20241022"),
                max_tokens=getattr(settings, "LLM_MAX_OUTPUT_TOKENS", 4096),
                temperature=getattr(settings, "LLM_TEMPERATURE", 0.7),
                timeout_seconds=getattr(settings, "LLM_TIMEOUT", 60),
                max_tool_calls=getattr(settings, "LLM_MAX_TOOL_CALLS", 10),
            )
        
        else:
            logger.info("Using mock provider")
            return MockAgentProvider()


def create_agent_provider() -> AgentProvider:
    """Provider for AgentService, chosen by AGENT_PROVIDER (mock or anthropic).

    Reads the environment first, then the project's .env file. Falls back to the
    mock provider when the Anthropic key is missing, so the app always starts.
    """
    from backend.app.agents.providers.anthropic_provider import AnthropicProvider, _setting

    choice = (_setting("AGENT_PROVIDER", "mock") or "mock").lower()
    if choice == "anthropic":
        provider = AnthropicProvider.from_settings()
        if provider is not None:
            logger.info("Using Anthropic agent provider", model=provider.model)
            return provider
        logger.warning("AGENT_PROVIDER=anthropic but ANTHROPIC_API_KEY is not set; using mock provider")
    return MockAgentProvider()

