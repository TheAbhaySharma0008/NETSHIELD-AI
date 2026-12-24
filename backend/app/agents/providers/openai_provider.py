"""OpenAI provider implementation."""

import json
from typing import Optional, Dict, Any, List
import asyncio

from openai import AsyncOpenAI
from openai.types.chat import ChatCompletionMessageParam, ChatCompletionToolParam

from backend.app.agents.providers.base import BaseLLMProvider
from backend.app.agents.models import AgentRequest, AgentResponse
from backend.app.agents.tools import ToolRegistry, AgentTool
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class OpenAIProvider(BaseLLMProvider):
    """OpenAI provider for agent reasoning."""

    def __init__(
        self,
        api_key: str,
        model: str = "gpt-4o-mini",
        max_tokens: int = 4096,
        temperature: float = 0.7,
        timeout_seconds: int = 60,
        max_tool_calls: int = 10,
        organization: Optional[str] = None,
    ):
        super().__init__(model, max_tokens, temperature, timeout_seconds, max_tool_calls)
        
        self.client = AsyncOpenAI(
            api_key=api_key,
            organization=organization,
            timeout=timeout_seconds,
            max_retries=2,
        )
        self.api_key = api_key  # For validation

    def validate_request(self, request: AgentRequest) -> Optional[str]:
        """Validate a request before execution."""
        if not request.purpose:
            return "Purpose is required"
        if not request.user_id:
            return "User ID is required"
        return None

    def get_available_capabilities(self) -> List[str]:
        """Get available capabilities."""
        return [
            "investigate_incident",
            "investigate_event",
            "search_events",
            "search_incidents",
            "summarize",
        ]

    async def _call_llm(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Call OpenAI API."""
        try:
            # Format messages for OpenAI
            formatted_messages: List[ChatCompletionMessageParam] = []
            for msg in messages:
                if msg["role"] == "system":
                    formatted_messages.append({
                        "role": "system",
                        "content": msg["content"],
                    })
                elif msg["role"] == "user":
                    formatted_messages.append({
                        "role": "user",
                        "content": msg["content"],
                    })
                elif msg["role"] == "assistant":
                    formatted_messages.append({
                        "role": "assistant",
                        "content": msg["content"],
                    })
                elif msg["role"] == "tool":
                    formatted_messages.append({
                        "role": "tool",
                        "tool_call_id": msg.get("tool_call_id", ""),
                        "content": json.dumps(msg.get("content", {})),
                    })

            # Prepare tools
            formatted_tools = None
            if tools:
                formatted_tools = [
                    {
                        "type": "function",
                        "function": {
                            "name": t["name"],
                            "description": t["description"],
                            "parameters": t["parameters"],
                        }
                    }
                    for t in tools
                ]

            response = await self.client.chat.completions.create(
                model=self.model,
                messages=formatted_messages,
                tools=formatted_tools,
                tool_choice="auto" if formatted_tools else None,
                temperature=self.temperature,
                max_tokens=self.max_tokens,
            )

            # Parse response
            choice = response.choices[0]
            result = {
                "content": choice.message.content or "",
                "tool_calls": [],
            }

            if choice.message.tool_calls:
                for tc in choice.message.tool_calls:
                    result["tool_calls"].append({
                        "id": tc.id,
                        "name": tc.function.name,
                        "arguments": json.loads(tc.function.arguments),
                    })

            return result

        except Exception as e:
            logger.error("OpenAI API call failed", error=str(e), exc_info=True)
            raise

    def _format_tools(self, tools: List[AgentTool]) -> List[Dict[str, Any]]:
        """Format tools for OpenAI API."""
        formatted = []
        for tool in tools:
            formatted.append({
                "name": tool.name,
                "description": tool.description,
                "parameters": tool.input_schema or {
                    "type": "object",
                    "properties": {},
                },
            })
        return formatted

    def _parse_tool_calls(self, response: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Parse tool calls from OpenAI response."""
        return response.get("tool_calls", [])

    def _parse_response(self, response: Dict[str, Any]) -> str:
        """Parse the text response from OpenAI."""
        return response.get("content", "")

    async def execute(self, request: AgentRequest) -> AgentResponse:
        """Execute an agent request using OpenAI."""
        try:
            # Build messages
            system_prompt = self._build_system_prompt(request)
            user_prompt = self._build_user_prompt(request)

            messages = [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ]

            # Get available tools
            all_tools = ToolRegistry.list_tools()
            tools = self._format_tools(all_tools)

            # Call LLM
            response = await self._call_llm(messages, tools)
            response_text = self._parse_response(response)
            tool_calls = self._parse_tool_calls(response)

            # Execute tools if any
            tool_results = []
            if tool_calls:
                # We need a user context - this should be passed in
                # For now, we use a placeholder - in production, user should be injected
                from backend.app.domain.users.models import User
                user = User(
                    id=request.user_id,
                    username="system",
                    role="ANALYST",
                )
                
                tool_results = self._execute_tools(
                    tool_calls,
                    user,
                    request.request_id,
                    request.request_id,
                )

            # Build response
            findings = self._extract_findings(response_text)
            recommendations = self._extract_recommendations(response_text)

            return AgentResponse(
                execution_id=request.request_id,
                summary=response_text[:500] + ("..." if len(response_text) > 500 else ""),
                findings=findings,
                evidence=tool_results,
                recommended_next_steps=recommendations,
                confidence=0.85,
                tool_calls=tool_calls,
                limitations=[
                    "OpenAI provider - responses may contain hallucinations",
                    "Tool results are sanitized and bounded",
                ],
            )

        except TimeoutError:
            logger.error("OpenAI execution timeout", request_id=request.request_id)
            return AgentResponse(
                execution_id=request.request_id,
                summary="OpenAI execution timed out. Please try again.",
                findings=[],
                evidence=[],
                recommended_next_steps=["Try a simpler query", "Check API availability"],
                confidence=0.0,
                tool_calls=[],
                limitations=["Timeout occurred"],
                status="TIMEOUT",
            )
        except Exception as e:
            logger.error("OpenAI execution failed", error=str(e), exc_info=True)
            return AgentResponse(
                execution_id=request.request_id,
                summary=f"OpenAI execution failed: {str(e)}",
                findings=[],
                evidence=[],
                recommended_next_steps=["Check OpenAI API key", "Check API availability"],
                confidence=0.0,
                tool_calls=[],
                limitations=["Provider error"],
                status="FAILED",
            )
