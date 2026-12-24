"""User management API routes."""

from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.app.api.dependencies.auth import (
    require_authenticated_user,
    require_user_read,
    require_user_create,
    require_user_update,
    require_user_disable,
    require_system_admin,
    get_auth_service,
)
from backend.app.api.schemas.users import (
    UserCreateRequest,
    UserResponse,
    UserListResponse,
    UserUpdateRequest,
    UserDisableRequest,
    UserRoleChangeRequest,
)
from backend.app.database.session import get_db
from backend.app.database.repositories.user_repository import UserRepository
from backend.app.services.auth_service import AuthService
from backend.app.services.audit_service import AuditService
from backend.app.database.repositories.audit_repository import AuditRepository
from backend.app.core.permissions import Role
from backend.app.domain.users.models import User
from backend.app.core.logging import get_logger

logger = get_logger(__name__)
router = APIRouter()


def get_user_service(db: Session = Depends(get_db)) -> AuthService:
    """Get user service dependency."""
    user_repo = UserRepository(db)
    audit_repo = AuditRepository(db)
    audit_service = AuditService(audit_repo)
    return AuthService(user_repo, audit_service)


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def create_user(
    request: UserCreateRequest,
    _: User = Depends(require_user_create),
    auth_service: AuthService = Depends(get_user_service),
) -> UserResponse:
    """
    Create a new user.
    
    Requires USER_CREATE permission.
    """
    # Check if username exists
    existing = auth_service.user_repository.get_by_username(request.username)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{request.username}' already exists",
        )
    
    # Check if email exists
    existing = auth_service.user_repository.get_by_email(request.email)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Email '{request.email}' already exists",
        )
    
    # Validate password
    is_valid, error = auth_service.validate_password_complexity(request.password)
    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=error,
        )
    
    # Create user
    user = User(
        username=request.username,
        email=request.email,
        password_hash=auth_service.hash_password(request.password),
        role=Role(request.role) if request.role else Role.ANALYST,
        is_active=True,
    )
    
    auth_service.user_repository.save(user)
    
    # Audit
    if auth_service.audit_service:
        auth_service.audit_service.log(
            actor_user_id=user.id,
            actor_type="USER",
            actor_username=user.username,
            action="user:create",
            resource_type="user",
            resource_id=user.id,
            outcome="SUCCESS",
            details={"username": user.username, "role": user.role.value},
        )
    
    return UserResponse.from_domain(user)


@router.get("/users", response_model=UserListResponse)
async def list_users(
    limit: int = 100,
    offset: int = 0,
    _: User = Depends(require_user_read),
    auth_service: AuthService = Depends(get_user_service),
) -> UserListResponse:
    """
    List users.
    
    Requires USER_READ permission.
    """
    users, total = auth_service.user_repository.list_users(
        limit=limit,
        offset=offset,
    )
    
    return UserListResponse(
        items=[UserResponse.from_domain(u) for u in users],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/users/{user_id}", response_model=UserResponse)
async def get_user(
    user_id: str,
    _: User = Depends(require_user_read),
    auth_service: AuthService = Depends(get_user_service),
) -> UserResponse:
    """
    Get a user by ID.
    
    Requires USER_READ permission.
    """
    user = auth_service.user_repository.get_by_id(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    
    return UserResponse.from_domain(user)


@router.put("/users/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: str,
    request: UserUpdateRequest,
    current_user: User = Depends(require_user_update),
    auth_service: AuthService = Depends(get_user_service),
) -> UserResponse:
    """
    Update a user.
    
    Requires USER_UPDATE permission.
    """
    user = auth_service.user_repository.get_by_id(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    
    # Users can only update themselves unless they're admin
    if current_user.id != user_id and current_user.role != Role.ADMINISTRATOR:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot update other users",
        )
    
    if request.email:
        # Check if email is taken by another user
        existing = auth_service.user_repository.get_by_email(request.email)
        if existing and existing.id != user_id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Email '{request.email}' already exists",
            )
        user.email = request.email
    
    if request.password:
        is_valid, error = auth_service.validate_password_complexity(request.password)
        if not is_valid:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=error,
            )
        user.password_hash = auth_service.hash_password(request.password)
    
    auth_service.user_repository.save(user)
    
    # Audit
    if auth_service.audit_service:
        auth_service.audit_service.log(
            actor_user_id=current_user.id,
            actor_type="USER",
            actor_username=current_user.username,
            action="user:update",
            resource_type="user",
            resource_id=user_id,
            outcome="SUCCESS",
            details={"username": user.username},
        )
    
    return UserResponse.from_domain(user)


@router.post("/users/{user_id}/disable", response_model=UserResponse)
async def disable_user(
    user_id: str,
    request: UserDisableRequest,
    _: User = Depends(require_user_disable),
    auth_service: AuthService = Depends(get_user_service),
) -> UserResponse:
    """
    Disable or enable a user.
    
    Requires USER_DISABLE permission.
    """
    user = auth_service.user_repository.get_by_id(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    
    # Prevent self-disabling
    if request.user_id and request.user_id == user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot disable yourself",
        )
    
    user.is_active = not request.disable
    auth_service.user_repository.save(user)
    
    # Audit
    if auth_service.audit_service:
        auth_service.audit_service.log(
            actor_user_id=user.id,
            actor_type="USER",
            actor_username=user.username,
            action="user:disable" if request.disable else "user:enable",
            resource_type="user",
            resource_id=user_id,
            outcome="SUCCESS",
            details={"username": user.username, "disabled": request.disable},
        )
    
    return UserResponse.from_domain(user)


@router.post("/users/{user_id}/role", response_model=UserResponse)
async def change_user_role(
    user_id: str,
    request: UserRoleChangeRequest,
    _: User = Depends(require_system_admin),
    auth_service: AuthService = Depends(get_user_service),
) -> UserResponse:
    """
    Change a user's role.
    
    Requires SYSTEM_ADMIN permission.
    """
    user = auth_service.user_repository.get_by_id(user_id)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    
    user.role = Role(request.role)
    auth_service.user_repository.save(user)
    
    # Audit
    if auth_service.audit_service:
        auth_service.audit_service.log(
            actor_user_id=user.id,
            actor_type="USER",
            actor_username=user.username,
            action="user:role:change",
            resource_type="user",
            resource_id=user_id,
            outcome="SUCCESS",
            details={"username": user.username, "new_role": request.role},
        )
    
    return UserResponse.from_domain(user)
