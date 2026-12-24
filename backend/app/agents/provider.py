"""Agent provider interface."""

from abc import ABC, abstractmethod
from typing import Optional, Dict, Any, List

from backend.app.agents.models import AgentRequest, AgentResponse


class AgentProvider(ABC):
    """
    Provider-independent agent interface.
    
    This abstract class defines the contract for all agent providers.
    """
    
    @abstractmethod
    def validate_request(self, request: AgentRequest) -> Optional[str]:
        """
        Validate an agent request.
        
        Args:
            request: Agent request
            
        Returns:
            Optional[str]: Error message or None if valid
        """
        pass
    
    @abstractmethod
    def get_available_capabilities(self) -> List[str]:
        """
        Get capabilities available from this provider.
        
        Returns:
            List[str]: List of capability names
        """
        pass
    
    @abstractmethod
    async def execute(self, request: AgentRequest) -> AgentResponse:
        """
        Execute an agent request.
        
        Args:
            request: Agent request
            
        Returns:
            AgentResponse: Agent response
        """
        pass
