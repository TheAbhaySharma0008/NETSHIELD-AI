"""Authentication API routes."""

from fastapi import APIRouter, Depends, HTTPException, status, Request
from pydantic import BaseModel

from backend.app.api.dependencies.auth import (
    get_current_user,
    require_authenticated_user,
    get_auth_service,
)
from backend.app.api.schemas.auth import (
    LoginRequest,
    LoginResponse,
    TokenRefreshRequest,
    TokenRefreshResponse,
    LogoutResponse,
    MeResponse,
    PasswordChangeRequest,
    PasswordChangeResponse,
)
from backend.app.services.auth_service import AuthService
from backend.app.domain.users.models import User
from backend.app.core.logging import get_logger

logger = get_logger(__name__)
router = APIRouter()


@router.post("/auth/login", response_model=LoginResponse)
async def login(
    request: LoginRequest,
    auth_service: AuthService = Depends(get_auth_service),
    req: Request = None,
) -> LoginResponse:
    """
    Authenticate user and return access token.
    """
    # Get client IP
    client_ip = None
    if req:
        client_ip = req.client.host if req.client else None
    
    user, token = auth_service.authenticate(
        username=request.username,
        password=request.password,
        source_ip=client_ip,
        request_id=None,  # TODO: Add request ID middleware
    )
    
    if not user or not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    return LoginResponse(
        access_token=token,
        token_type="Bearer",
        user=user.to_dict(),
    )


@router.get("/auth/me", response_model=MeResponse)
async def get_current_user_info(
    user: User = Depends(require_authenticated_user),
) -> MeResponse:
    """
    Get current authenticated user information.
    """
    return MeResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        role=user.role.value,
        is_active=user.is_active,
        created_at=user.created_at,
        last_login_at=user.last_login_at,
        permissions=[],
    )


@router.post("/auth/logout", response_model=LogoutResponse)
async def logout(
    user: User = Depends(require_authenticated_user),
) -> LogoutResponse:
    """
    Logout current user.
    
    Note: With JWT stateless tokens, logout is client-side.
    This endpoint just acknowledges the logout.
    """
    return LogoutResponse(
        success=True,
        message="Logged out successfully",
    )


@router.post("/auth/change-password", response_model=PasswordChangeResponse)
async def change_password(
    request: PasswordChangeRequest,
    user: User = Depends(require_authenticated_user),
    auth_service: AuthService = Depends(get_auth_service),
) -> PasswordChangeResponse:
    """
    Change current user's password.
    """
    # Verify current password
    if not auth_service.verify_password(request.current_password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect",
        )
    
    # Validate new password
    is_valid, error = auth_service.validate_password_complexity(request.new_password)
    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=error,
        )
    
    # Hash and update password
    user.password_hash = auth_service.hash_password(request.new_password)
    auth_service.user_repository.save(user)
    
    # Log password change
    if auth_service.audit_service:
        auth_service.audit_service.log(
            actor_user_id=user.id,
            actor_type="USER",
            actor_username=user.username,
            action="user:password:change",
            resource_type="user",
            resource_id=user.id,
            outcome="SUCCESS",
            details={"username": user.username},
        )
    
    return PasswordChangeResponse(success=True, message="Password changed successfully")
