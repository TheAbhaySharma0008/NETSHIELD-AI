"""Enumeration types for SecurityEvent."""

from enum import Enum


class EventType(str, Enum):
    """Classification of security event types."""
    
    NETWORK_ACTIVITY = "NETWORK_ACTIVITY"
    PORT_SCAN = "PORT_SCAN"
    BRUTE_FORCE = "BRUTE_FORCE"
    ANOMALY = "ANOMALY"
    MALWARE = "MALWARE"
    INTRUSION = "INTRUSION"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    AUTHENTICATION_FAILURE = "AUTHENTICATION_FAILURE"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    RECONNAISSANCE = "RECONNAISSANCE"
    OTHER = "OTHER"


class Severity(str, Enum):
    """Severity level of a security event."""
    
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    
    @classmethod
    def from_int(cls, value: int) -> "Severity":
        """Convert integer score to Severity."""
        if value >= 8:
            return cls.CRITICAL
        elif value >= 5:
            return cls.HIGH
        elif value >= 3:
            return cls.MEDIUM
        else:
            return cls.LOW


class DetectionMethod(str, Enum):
    """Method used to detect the security event."""
    
    RULE = "RULE"
    SIGNATURE = "SIGNATURE"
    STATISTICAL = "STATISTICAL"
    MACHINE_LEARNING = "MACHINE_LEARNING"
    BEHAVIORAL = "BEHAVIORAL"
    CORRELATION = "CORRELATION"
    MANUAL = "MANUAL"
    HYBRID = "HYBRID"


class Protocol(str, Enum):
    """Network protocol."""
    
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    SSH = "SSH"
    FTP = "FTP"
    SMTP = "SMTP"
    OTHER = "OTHER"
    
    @classmethod
    def from_iana(cls, protocol_number: int) -> "Protocol":
        """Convert IANA protocol number to Protocol."""
        mapping = {
            6: cls.TCP,
            17: cls.UDP,
            1: cls.ICMP,
            80: cls.HTTP,  # Not IANA, but common
            443: cls.HTTPS,
            53: cls.DNS,
            22: cls.SSH,
            21: cls.FTP,
            25: cls.SMTP,
        }
        return mapping.get(protocol_number, cls.OTHER)


class AttackCategory(str, Enum):
    """MITRE ATT&CK inspired attack categories."""
    
    RECONNAISSANCE = "RECONNAISSANCE"
    RESOURCE_DEVELOPMENT = "RESOURCE_DEVELOPMENT"
    INITIAL_ACCESS = "INITIAL_ACCESS"
    EXECUTION = "EXECUTION"
    PERSISTENCE = "PERSISTENCE"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    DEFENSE_EVASION = "DEFENSE_EVASION"
    CREDENTIAL_ACCESS = "CREDENTIAL_ACCESS"
    DISCOVERY = "DISCOVERY"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    COLLECTION = "COLLECTION"
    COMMAND_AND_CONTROL = "COMMAND_AND_CONTROL"
    EXFILTRATION = "EXFILTRATION"
    IMPACT = "IMPACT"
    UNKNOWN = "UNKNOWN"
