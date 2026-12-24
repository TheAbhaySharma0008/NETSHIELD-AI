"""Authorization service for RBAC."""

from typing import Optional, Set
from functools import wraps

from backend.app.core.permissions import Permission, Role, has_permission, get_permissions
from backend.app.domain.users.models import User
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class AuthorizationService:
    """Service for authorization decisions."""
    
    def __init__(self, audit_service=None):
        """Initialize authorization service."""
        self.audit_service = audit_service
    
    def has_permission(self, user: Optional[User], permission: Permission) -> bool:
        """
        Check if user has a specific permission.
        
        Args:
            user: User to check
            permission: Permission to check
            
        Returns:
            bool: True if user has permission
        """
        if not user or not user.is_active:
            return False
        
        return has_permission(user.role, permission)
    
    def get_permissions(self, user: Optional[User]) -> Set[Permission]:
        """
        Get all permissions for a user.
        
        Args:
            user: User to check
            
        Returns:
            Set[Permission]: User's permissions
        """
        if not user or not user.is_active:
            return set()
        
        return get_permissions(user.role)
    
    def require_permission(
        self,
        user: Optional[User],
        permission: Permission,
        resource_id: Optional[str] = None,
        request_id: Optional[str] = None,
    ) -> bool:
        """
        Require a specific permission.
        
        Args:
            user: User to check
            permission: Permission required
            resource_id: Resource being accessed (for audit)
            request_id: Request ID (for audit)
            
        Returns:
            bool: True if authorized
            
        Raises:
            PermissionError: If not authorized
        """
        if self.has_permission(user, permission):
            return True
        
        # Log authorization failure
        if self.audit_service:
            self.audit_service.log(
                actor_user_id=user.id if user else None,
                actor_type="USER" if user else "SYSTEM",
                actor_username=user.username if user else None,
                action=f"auth:permission_denied:{permission.value}",
                resource_type="permission",
                resource_id=resource_id,
                outcome="DENIED",
                request_id=request_id,
                details={
                    "permission": permission.value,
                    "user_role": user.role.value if user else None,
                    "resource_id": resource_id,
                },
            )
        
        return False
    
    def require_role(self, user: Optional[User], role: Role) -> bool:
        """
        Require a specific role.
        
        Args:
            user: User to check
            role: Role required
            
        Returns:
            bool: True if authorized
        """
        if not user or not user.is_active:
            return False
        
        return user.role == role
    
    def can_access_resource(
        self,
        user: Optional[User],
        resource_owner_id: Optional[str],
        permission: Permission,
    ) -> bool:
        """
        Check if user can access a specific resource.
        
        Args:
            user: User to check
            resource_owner_id: Owner of the resource
            permission: Permission required
            
        Returns:
            bool: True if authorized
        """
        # Administrators can access everything
        if user and user.role == Role.ADMINISTRATOR:
            return True
        
        # Users can access their own resources
        if resource_owner_id and user and user.id == resource_owner_id:
            return True
        
        # Check permission
        return self.has_permission(user, permission)
