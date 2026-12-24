"""Permission definitions for RBAC."""

from enum import Enum, auto
from typing import Set, Dict


class Permission(str, Enum):
    """System permissions."""
    
    # Event permissions
    EVENT_READ = "event:read"
    EVENT_CREATE = "event:create"
    EVENT_DELETE = "event:delete"  # Admin only
    
    # Incident permissions
    INCIDENT_READ = "incident:read"
    INCIDENT_CREATE = "incident:create"
    INCIDENT_UPDATE = "incident:update"
    INCIDENT_ASSIGN = "incident:assign"
    INCIDENT_RESOLVE = "incident:resolve"
    INCIDENT_DELETE = "incident:delete"  # Admin only
    
    # Correlation permissions
    CORRELATION_READ = "correlation:read"
    CORRELATION_CREATE = "correlation:create"
    
    # Risk permissions
    RISK_READ = "risk:read"
    RISK_CALCULATE = "risk:calculate"
    
    # ML permissions
    ML_READ = "ml:read"
    ML_RUN = "ml:run"
    ML_TRAIN = "ml:train"  # Admin only
    
    # User permissions
    USER_READ = "user:read"
    USER_CREATE = "user:create"
    USER_UPDATE = "user:update"
    USER_DISABLE = "user:disable"
    USER_DELETE = "user:delete"  # Admin only
    USER_ROLE_CHANGE = "user:role:change"
    
    # Audit permissions
    AUDIT_READ = "audit:read"
    AUDIT_EXPORT = "audit:export"  # Admin only
    
    # System permissions
    SYSTEM_ADMIN = "system:admin"
    SYSTEM_CONFIG = "system:config"
    SYSTEM_MONITOR = "system:monitor"
    
    # Agent permissions (future)
    AGENT_USE = "agent:use"
    AGENT_READ = "agent:read"
    AGENT_ADMIN = "agent:admin"


class Role(str, Enum):
    """User roles."""
    
    ANALYST = "ANALYST"
    ADMINISTRATOR = "ADMINISTRATOR"
    SERVICE = "SERVICE"


# Role to permission mapping
ROLE_PERMISSIONS: Dict[Role, Set[Permission]] = {
    Role.ANALYST: {
        # Events
        Permission.EVENT_READ,
        Permission.EVENT_CREATE,
        
        # Incidents
        Permission.INCIDENT_READ,
        Permission.INCIDENT_CREATE,
        Permission.INCIDENT_UPDATE,
        Permission.INCIDENT_ASSIGN,
        Permission.INCIDENT_RESOLVE,
        
        # Correlation
        Permission.CORRELATION_READ,
        Permission.CORRELATION_CREATE,
        
        # Risk
        Permission.RISK_READ,
        Permission.RISK_CALCULATE,
        
        # ML
        Permission.ML_READ,
        Permission.ML_RUN,
        
        # Agent (future)
        Permission.AGENT_USE,
        Permission.AGENT_READ,
    },
    
    Role.ADMINISTRATOR: {
        # All analyst permissions
        Permission.EVENT_READ,
        Permission.EVENT_CREATE,
        Permission.EVENT_DELETE,
        
        Permission.INCIDENT_READ,
        Permission.INCIDENT_CREATE,
        Permission.INCIDENT_UPDATE,
        Permission.INCIDENT_ASSIGN,
        Permission.INCIDENT_RESOLVE,
        Permission.INCIDENT_DELETE,
        
        Permission.CORRELATION_READ,
        Permission.CORRELATION_CREATE,
        
        Permission.RISK_READ,
        Permission.RISK_CALCULATE,
        
        Permission.ML_READ,
        Permission.ML_RUN,
        Permission.ML_TRAIN,
        
        Permission.USER_READ,
        Permission.USER_CREATE,
        Permission.USER_UPDATE,
        Permission.USER_DISABLE,
        Permission.USER_DELETE,
        Permission.USER_ROLE_CHANGE,
        
        Permission.AUDIT_READ,
        Permission.AUDIT_EXPORT,
        
        Permission.SYSTEM_ADMIN,
        Permission.SYSTEM_CONFIG,
        Permission.SYSTEM_MONITOR,
        
        Permission.AGENT_USE,
        Permission.AGENT_READ,
        Permission.AGENT_ADMIN,
    },
    
    Role.SERVICE: {
        # Service accounts have minimal permissions
        Permission.EVENT_READ,
        Permission.EVENT_CREATE,
        Permission.INCIDENT_READ,
        Permission.CORRELATION_READ,
        Permission.RISK_READ,
        Permission.ML_READ,
        Permission.ML_RUN,
        Permission.AGENT_USE,
    },
}


def has_permission(role: Role, permission: Permission) -> bool:
    """Check if a role has a specific permission."""
    return permission in ROLE_PERMISSIONS.get(role, set())


def get_permissions(role: Role) -> Set[Permission]:
    """Get all permissions for a role."""
    return ROLE_PERMISSIONS.get(role, set())
