"""Correlation enums."""

from enum import Enum


class CorrelationStatus(str, Enum):
    """Status of a correlation group."""
    
    OPEN = "OPEN"
    UPDATING = "UPDATING"
    CLOSED = "CLOSED"
    MERGED = "MERGED"


class CorrelationType(str, Enum):
    """Type of correlation."""
    
    SAME_SOURCE = "SAME_SOURCE"
    SAME_DESTINATION = "SAME_DESTINATION"
    SAME_SOURCE_DESTINATION = "SAME_SOURCE_DESTINATION"
    TEMPORAL = "TEMPORAL"
    FREQUENCY = "FREQUENCY"
    ATTACK_PROGRESSION = "ATTACK_PROGRESSION"
    MULTI_DETECTOR = "MULTI_DETECTOR"
    HISTORICAL = "HISTORICAL"


class RelationshipType(str, Enum):
    """Type of relationship between events."""
    
    SAME_SOURCE = "SAME_SOURCE"
    SAME_DESTINATION = "SAME_DESTINATION"
    SAME_SOURCE_DESTINATION = "SAME_SOURCE_DESTINATION"
    TEMPORAL_SEQUENCE = "TEMPORAL_SEQUENCE"
    ATTACK_PROGRESSION = "ATTACK_PROGRESSION"
    FREQUENCY_BASED = "FREQUENCY_BASED"
    DETECTOR_AGREEMENT = "DETECTOR_AGREEMENT"
    HISTORICAL_REPEAT = "HISTORICAL_REPEAT"


class AttackStage(str, Enum):
    """Attack stage classification."""
    
    RECONNAISSANCE = "RECONNAISSANCE"
    SCANNING = "SCANNING"
    INITIAL_ACCESS = "INITIAL_ACCESS"
    CREDENTIAL_ATTACK = "CREDENTIAL_ATTACK"
    EXPLOITATION = "EXPLOITATION"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    COMMAND_AND_CONTROL = "COMMAND_AND_CONTROL"
    EXFILTRATION = "EXFILTRATION"
    IMPACT = "IMPACT"
    UNKNOWN = "UNKNOWN"


# Mapping from event types and detectors to attack stages
EVENT_TO_STAGE = {
    # Reconnaissance
    "PORT_SCAN": AttackStage.RECONNAISSANCE,
    "NETWORK_SWEEP": AttackStage.RECONNAISSANCE,
    "VULNERABILITY_SCAN": AttackStage.RECONNAISSANCE,
    
    # Scanning
    "PORT_SCAN": AttackStage.SCANNING,
    "HOST_SCAN": AttackStage.SCANNING,
    
    # Initial Access
    "PHISHING": AttackStage.INITIAL_ACCESS,
    "EXPLOIT": AttackStage.INITIAL_ACCESS,
    "INFILTRATION": AttackStage.INITIAL_ACCESS,
    
    # Credential Attack
    "BRUTE_FORCE": AttackStage.CREDENTIAL_ATTACK,
    "PASSWORD_SPRAY": AttackStage.CREDENTIAL_ATTACK,
    "AUTHENTICATION_FAILURE": AttackStage.CREDENTIAL_ATTACK,
    
    # Exploitation
    "EXPLOIT": AttackStage.EXPLOITATION,
    "SHELLCODE": AttackStage.EXPLOITATION,
    
    # Lateral Movement
    "LATERAL_MOVEMENT": AttackStage.LATERAL_MOVEMENT,
    "INTERNAL_SCAN": AttackStage.LATERAL_MOVEMENT,
    
    # C2
    "COMMAND_AND_CONTROL": AttackStage.COMMAND_AND_CONTROL,
    "BEACON": AttackStage.COMMAND_AND_CONTROL,
    
    # Exfiltration
    "DATA_EXFILTRATION": AttackStage.EXFILTRATION,
    "DATA_UPLOAD": AttackStage.EXFILTRATION,
    
    # Impact
    "DDoS": AttackStage.IMPACT,
    "RANSOMWARE": AttackStage.IMPACT,
    "DATA_DESTRUCTION": AttackStage.IMPACT,
}


def get_attack_stage(event_type: str, detector: str) -> AttackStage:
    """Map event to attack stage."""
    # Check direct mapping
    if event_type in EVENT_TO_STAGE:
        return EVENT_TO_STAGE[event_type]
    
    # Check detector name patterns
    detector_lower = detector.lower()
    if any(word in detector_lower for word in ["scan", "sweep", "probe"]):
        return AttackStage.RECONNAISSANCE
    if any(word in detector_lower for word in ["brute", "spray", "auth"]):
        return AttackStage.CREDENTIAL_ATTACK
    if any(word in detector_lower for word in ["exploit", "shell", "inject"]):
        return AttackStage.EXPLOITATION
    
    return AttackStage.UNKNOWN
