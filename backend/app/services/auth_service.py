"""Authentication service."""

from typing import Optional, Tuple
from datetime import datetime, timedelta, timezone
import secrets

from jose import jwt
from passlib.context import CryptContext

from backend.app.config import get_settings
from backend.app.domain.users.models import User
from backend.app.database.repositories.user_repository import UserRepository
from backend.app.services.audit_service import AuditService
from backend.app.domain.audit.models import ActorType, AuditOutcome
from backend.app.core.logging import get_logger

logger = get_logger(__name__)

# Password hashing context
pwd_context = CryptContext(
    schemes=["bcrypt", "argon2", "pbkdf2_sha256"],
    deprecated="auto",
    bcrypt__rounds=12,
)


class AuthService:
    """Service for authentication operations."""
    
    def __init__(
        self,
        user_repository: UserRepository,
        audit_service: Optional[AuditService] = None,
    ):
        """
        Initialize auth service.
        
        Args:
            user_repository: User repository
            audit_service: Audit service for logging
        """
        self.user_repository = user_repository
        self.audit_service = audit_service
        self.settings = get_settings()
    
    def authenticate(
        self,
        username: str,
        password: str,
        source_ip: Optional[str] = None,
        request_id: Optional[str] = None,
    ) -> Tuple[Optional[User], Optional[str]]:
        """
        Authenticate a user.
        
        Args:
            username: Username
            password: Password
            source_ip: Client IP
            request_id: Request ID
            
        Returns:
            Tuple[Optional[User], Optional[str]]: (user, error_message)
        """
        # Get user
        user = self.user_repository.get_by_username(username)
        
        if not user:
            # Generic error to avoid user enumeration
            self._log_auth_failure(
                username=username,
                source_ip=source_ip,
                request_id=request_id,
                reason="user_not_found",
            )
            return None, "Invalid username or password"
        
        # Check if user can authenticate
        if not user.can_authenticate():
            self._log_auth_failure(
                username=username,
                source_ip=source_ip,
                request_id=request_id,
                reason="account_locked" if user.is_locked() else "account_inactive",
                user_id=user.id,
            )
            if user.is_locked():
                return None, "Account is locked. Please try again later."
            return None, "Account is inactive"
        
        # Verify password
        if not self.verify_password(password, user.password_hash):
            # Increment failed login count
            user.failed_login_count += 1
            
            # Lock account if threshold exceeded
            if user.failed_login_count >= self.settings.AUTH_MAX_FAILED_LOGINS:
                user.locked_until = datetime.now(timezone.utc) + timedelta(
                    minutes=self.settings.AUTH_LOCKOUT_MINUTES
                )
                self.user_repository.save(user)
                self._log_auth_failure(
                    username=username,
                    source_ip=source_ip,
                    request_id=request_id,
                    reason="locked",
                    user_id=user.id,
                )
                return None, "Account locked due to multiple failed attempts"
            
            self.user_repository.save(user)
            self._log_auth_failure(
                username=username,
                source_ip=source_ip,
                request_id=request_id,
                reason="invalid_password",
                user_id=user.id,
            )
            return None, "Invalid username or password"
        
        # Successful authentication
        user.failed_login_count = 0
        user.locked_until = None
        user.last_login_at = datetime.now(timezone.utc)
        self.user_repository.save(user)
        
        # Create access token
        token = self.create_access_token(user)
        
        self._log_auth_success(
            user=user,
            source_ip=source_ip,
            request_id=request_id,
        )
        
        return user, token
    
    def verify_password(self, plain_password: str, hashed_password: str) -> bool:
        """Verify a password against its hash."""
        try:
            return pwd_context.verify(plain_password, hashed_password)
        except Exception:
            return False
    
    def hash_password(self, password: str) -> str:
        """Hash a password."""
        return pwd_context.hash(password)
    
    def create_access_token(self, user: User) -> str:
        """
        Create JWT access token.
        
        Args:
            user: Authenticated user
            
        Returns:
            str: JWT token
        """
        expire = datetime.now(timezone.utc) + timedelta(
            minutes=self.settings.AUTH_TOKEN_EXPIRE_MINUTES
        )
        
        payload = {
            "sub": user.id,
            "username": user.username,
            "role": user.role.value,
            "exp": expire,
            "iat": datetime.now(timezone.utc),
            "iss": self.settings.AUTH_ISSUER,
            "aud": self.settings.AUTH_AUDIENCE,
        }
        
        token = jwt.encode(
            payload,
            self.settings.SECRET_KEY,
            algorithm=self.settings.AUTH_ALGORITHM,
        )
        
        return token
    
    def decode_token(self, token: str) -> Optional[dict]:
        """
        Decode and validate JWT token.
        
        Args:
            token: JWT token
            
        Returns:
            Optional[dict]: Decoded payload or None if invalid
        """
        try:
            payload = jwt.decode(
                token,
                self.settings.SECRET_KEY,
                algorithms=[self.settings.AUTH_ALGORITHM],
                audience=self.settings.AUTH_AUDIENCE,
                issuer=self.settings.AUTH_ISSUER,
            )
            
            # Check expiration
            exp = payload.get("exp")
            if exp:
                exp_time = datetime.fromtimestamp(exp, tz=timezone.utc)
                if exp_time < datetime.now(timezone.utc):
                    return None
            
            return payload
            
        except Exception as e:
            logger.debug("Token decode failed", error=str(e))
            return None
    
    def get_user_from_token(self, token: str) -> Optional[User]:
        """
        Get user from token.
        
        Args:
            token: JWT token
            
        Returns:
            Optional[User]: User if token is valid
        """
        payload = self.decode_token(token)
        if not payload:
            return None
        
        user_id = payload.get("sub")
        if not user_id:
            return None
        
        user = self.user_repository.get_by_id(user_id)
        if not user or not user.is_active:
            return None
        
        return user
    
    def validate_password_complexity(self, password: str) -> Tuple[bool, Optional[str]]:
        """
        Validate password complexity.
        
        Returns:
            Tuple[bool, Optional[str]]: (is_valid, error_message)
        """
        if len(password) < self.settings.AUTH_MIN_PASSWORD_LENGTH:
            return False, f"Password must be at least {self.settings.AUTH_MIN_PASSWORD_LENGTH} characters"
        
        # Check for common patterns (simplified)
        if password.lower() in ["password", "admin", "123456", "qwerty"]:
            return False, "Password is too common"
        
        return True, None
    
    def _log_auth_success(self, user: User, source_ip: Optional[str], request_id: Optional[str]):
        """Log successful authentication."""
        if self.audit_service:
            self.audit_service.log(
                actor_user_id=user.id,
                actor_type=ActorType.USER,
                actor_username=user.username,
                action="auth:login",
                resource_type="user",
                resource_id=user.id,
                outcome=AuditOutcome.SUCCESS,
                source_ip=source_ip,
                request_id=request_id,
                details={"username": user.username},
            )
    
    def _log_auth_failure(
        self,
        username: str,
        source_ip: Optional[str],
        request_id: Optional[str],
        reason: str,
        user_id: Optional[str] = None,
    ):
        """Log failed authentication."""
        if self.audit_service:
            self.audit_service.log(
                actor_user_id=user_id,
                actor_type=ActorType.USER,
                actor_username=username,
                action="auth:login",
                resource_type="user",
                resource_id=user_id,
                outcome=AuditOutcome.FAILURE,
                source_ip=source_ip,
                request_id=request_id,
                details={"reason": reason, "username": username},
            )
    
    def validate_token(self, token: str) -> Optional[User]:
        """Validate token and return user."""
        return self.get_user_from_token(token)
