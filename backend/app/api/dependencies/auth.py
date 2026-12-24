"""Authentication and authorization dependencies."""

from typing import Optional
from fastapi import Depends, HTTPException, Query, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from backend.app.database.session import get_db
from backend.app.database.repositories.user_repository import UserRepository
from backend.app.database.repositories.audit_repository import AuditRepository
from backend.app.services.auth_service import AuthService
from backend.app.services.authorization_service import AuthorizationService
from backend.app.services.audit_service import AuditService
from backend.app.core.permissions import Permission, Role
from backend.app.domain.users.models import User
from backend.app.core.logging import get_logger

logger = get_logger(__name__)

security = HTTPBearer(auto_error=False)


def get_auth_service(db: Session = Depends(get_db)) -> AuthService:
    """Get auth service dependency."""
    user_repo = UserRepository(db)
    audit_repo = AuditRepository(db)
    audit_service = AuditService(audit_repo)
    return AuthService(user_repo, audit_service)


def get_authorization_service(
    audit_service: AuditService = Depends(lambda: AuditService(None)),
) -> AuthorizationService:
    """Get authorization service dependency."""
    return AuthorizationService(audit_service)


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    auth_service: AuthService = Depends(get_auth_service),
) -> Optional[User]:
    """
    Get current authenticated user.
    
    Returns None if not authenticated (for optional auth).
    """
    if not credentials:
        return None
    
    token = credentials.credentials
    user = auth_service.get_user_from_token(token)
    
    if not user:
        return None
    
    return user


async def require_authenticated_user(
    user: Optional[User] = Depends(get_current_user),
) -> User:
    """
    Require an authenticated user.
    
    Raises:
        HTTPException: If not authenticated
    """
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive",
        )
    
    return user


def require_permission(permission: Permission):
    """Return a FastAPI dependency requiring the supplied permission."""
    async def dependency(
        user: User = Depends(require_authenticated_user),
        authorization_service: AuthorizationService = Depends(get_authorization_service),
    ) -> User:
        if not authorization_service.has_permission(user, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: {permission.value}",
            )
        return user
    return dependency

def require_role(role: Role):
    """Return a FastAPI dependency requiring the supplied role."""
    async def dependency(user: User = Depends(require_authenticated_user)) -> User:
        if user.role != role:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role required: {role.value}",
            )
        return user
    return dependency


# Convenience permission dependencies
def require_event_read(user: User = Depends(require_permission(Permission.EVENT_READ))) -> User:
    return user


def require_event_create(user: User = Depends(require_permission(Permission.EVENT_CREATE))) -> User:
    return user


def require_incident_read(user: User = Depends(require_permission(Permission.INCIDENT_READ))) -> User:
    return user


def require_incident_create(user: User = Depends(require_permission(Permission.INCIDENT_CREATE))) -> User:
    return user


def require_incident_update(user: User = Depends(require_permission(Permission.INCIDENT_UPDATE))) -> User:
    return user


def require_incident_assign(user: User = Depends(require_permission(Permission.INCIDENT_ASSIGN))) -> User:
    return user


def require_incident_resolve(user: User = Depends(require_permission(Permission.INCIDENT_RESOLVE))) -> User:
    return user


def require_risk_read(user: User = Depends(require_permission(Permission.RISK_READ))) -> User:
    return user


def require_risk_calculate(user: User = Depends(require_permission(Permission.RISK_CALCULATE))) -> User:
    return user


def require_ml_read(user: User = Depends(require_permission(Permission.ML_READ))) -> User:
    return user


def require_ml_run(user: User = Depends(require_permission(Permission.ML_RUN))) -> User:
    return user


def require_user_read(user: User = Depends(require_permission(Permission.USER_READ))) -> User:
    return user


def require_user_create(user: User = Depends(require_permission(Permission.USER_CREATE))) -> User:
    return user


def require_user_update(user: User = Depends(require_permission(Permission.USER_UPDATE))) -> User:
    return user


def require_user_disable(user: User = Depends(require_permission(Permission.USER_DISABLE))) -> User:
    return user


def require_audit_read(user: User = Depends(require_permission(Permission.AUDIT_READ))) -> User:
    return user


def require_system_admin(user: User = Depends(require_permission(Permission.SYSTEM_ADMIN))) -> User:
    return user


def require_admin(user: User = Depends(require_role(Role.ADMINISTRATOR))) -> User:
    return user


async def require_stream_user(
    token: Optional[str] = Query(None, description="JWT for clients that cannot send headers (browser EventSource)"),
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    auth_service: AuthService = Depends(get_auth_service),
) -> User:
    """Authenticate a streaming request from the Authorization header or ?token=.

    Browsers' EventSource cannot set headers, so the dashboard's live feed
    passes the same JWT as a query parameter. Used only by the SSE route.
    """
    raw = credentials.credentials if credentials else token
    user = auth_service.get_user_from_token(raw) if raw else None
    return await require_authenticated_user(user)
