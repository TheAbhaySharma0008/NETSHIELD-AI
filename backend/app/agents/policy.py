"""Policy engine for agent tool authorization."""
from enum import Enum
from typing import Dict, Any, Optional, Union
from backend.app.core.permissions import has_permission, Permission, Role
from backend.app.agents.tools import ToolRegistry


class PolicyDecision(str, Enum):
    """Policy decision outcomes.

    ALLOW/DENY are the canonical values used by evaluate_tool_call().
    ALLOWED/DENIED are legacy aliases kept for backward compatibility
    with the existing evaluate() method and any callers that depend on them.
    """
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRES_APPROVAL = "REQUIRES_APPROVAL"
    # Legacy aliases
    ALLOWED = "ALLOWED"
    DENIED = "DENIED"


class PolicyResult:
    def __init__(self, decision, reason=""):
        self.decision = decision
        self.reason = reason


class AgentPolicyEngine:
    """Policy engine that enforces RBAC for agent tool usage."""

    # ------------------------------------------------------------------ #
    # Core permission check (used by tests/pipeline_e)
    # ------------------------------------------------------------------ #
    def has_permission(self, user, permission: Permission) -> bool:
        """Check whether *user* holds the given Permission.

        Delegates to the project-wide ``has_permission`` helper so that
        the single source-of-truth for ROLE_PERMISSIONS is never duplicated.
        """
        role = getattr(user, "role", None)
        if role is None:
            return False
        return has_permission(role, permission)

    # ------------------------------------------------------------------ #
    # Tool-call evaluation (used by tests/pipeline_e)
    # ------------------------------------------------------------------ #
    def evaluate_tool_call(
        self,
        user,
        tool_or_name: Union[str, Any],
        arguments: Optional[Dict[str, Any]] = None,
    ) -> PolicyDecision:
        """Evaluate whether *user* may invoke a tool.

        *tool_or_name* may be either the tool name (str) or an AgentTool
        object — the test passes the object directly from ToolRegistry.list_tools().

        Returns one of PolicyDecision.ALLOW / DENY / REQUIRES_APPROVAL.
        """
        # Normalise: accept AgentTool objects or plain name strings
        from backend.app.agents.tools import AgentTool
        if isinstance(tool_or_name, AgentTool):
            tool = tool_or_name
        else:
            tool = ToolRegistry.get(tool_or_name)

        if tool is None:
            return PolicyDecision.DENY

        required = tool.required_permission
        if required is not None and not has_permission(
            getattr(user, "role", None), required
        ):
            return PolicyDecision.DENY

        if getattr(tool, "risk_class", None) and str(getattr(tool, "risk_class", "")).endswith("CONTROL"):
            return PolicyDecision.REQUIRES_APPROVAL

        return PolicyDecision.ALLOW

    # ------------------------------------------------------------------ #
    # Legacy evaluate() — kept for existing callers in AgentService
    # ------------------------------------------------------------------ #
    def evaluate(self, user, tool_name, arguments=None):
        """Legacy method: returns a PolicyResult with ALLOWED/DENIED values."""
        tool = ToolRegistry.get(tool_name)
        if not tool:
            return PolicyResult(PolicyDecision.DENIED, "Unknown tool")
        if not has_permission(user.role, tool.required_permission):
            return PolicyResult(PolicyDecision.DENIED, "Permission denied")
        if getattr(tool, "risk_class", None) and str(getattr(tool, "risk_class")).endswith("CONTROL"):
            return PolicyResult(PolicyDecision.REQUIRES_APPROVAL, "Control tools require approval")
        return PolicyResult(PolicyDecision.ALLOWED, "Allowed")

    # ------------------------------------------------------------------ #
    # Tool listing (used by tests/pipeline_e)
    # ------------------------------------------------------------------ #
    def get_available_tools(self, user):
        """Return tool dicts for all tools the user's role may use."""
        return [
            t.to_dict()
            for t in ToolRegistry.list_tools()
            if t.required_permission is None
            or has_permission(getattr(user, "role", None), t.required_permission)
        ]
