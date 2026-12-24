"""ML detector for integration with detection framework."""

from typing import List, Optional, Dict, Any

from backend.app.detection.base import BaseDetector, DetectionResult, DetectorType
from backend.app.domain.events.enums import DetectionMethod
from backend.app.ml.schemas import InferenceStatus
from backend.app.detection.models import NetworkObservation
from backend.app.ml.service import MLService
from backend.app.ml.registry import MLRegistry
from backend.app.domain.events.enums import EventType, Severity, AttackCategory
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class MLDetector(BaseDetector):
    """
    ML detector for detection framework integration.
    
    Converts ML predictions to DetectionResults.
    """
    
    name = "ml_detector"
    
    def __init__(
        self,
        version: str = "1.0",
        enabled: bool = True,
        ml_service: Optional[MLService] = None,
        confidence_threshold: float = 0.5,
        classification_to_severity: Optional[Dict[str, Severity]] = None,
    ):
        """
        Initialize ML detector.
        
        Args:
            version: Detector version
            enabled: Whether detector is active
            ml_service: ML service instance
            confidence_threshold: Minimum confidence for detection
            classification_to_severity: Mapping of classifications to severity
        """
        super().__init__(
            name=self.name,
            version=version,
            enabled=enabled,
            detector_type=DetectorType.MACHINE_LEARNING,
            description="ML-based detection using trained model",
        )
        
        self.ml_service = ml_service or MLRegistry().get_default()
        self.confidence_threshold = confidence_threshold
        # Events from this detector are marked as ML detections, which is what
        # the risk engine's ML-confidence factor looks for.
        self._detection_method = DetectionMethod.MACHINE_LEARNING
        
        # Default classification mapping
        self.classification_to_severity = classification_to_severity or {
            "Benign": Severity.LOW,
            "PortScan": Severity.MEDIUM,
            "BruteForce": Severity.HIGH,
            # Labels produced by the CSE-CIC-IDS2018 models in ai/models/
            "FTP-BruteForce": Severity.HIGH,
            "SSH-Bruteforce": Severity.HIGH,
            "DDoS": Severity.CRITICAL,
            "Infiltration": Severity.HIGH,
            "WebAttack": Severity.MEDIUM,
            "Bot": Severity.MEDIUM,
            "Malware": Severity.HIGH,
        }
    
    def detect(self, observation: NetworkObservation) -> List[DetectionResult]:
        """
        Run ML detection on observation.
        
        Args:
            observation: Network observation
            
        Returns:
            List[DetectionResult]: Detection results
        """
        results = []
        
        if not self.ml_service or not self.ml_service.is_ready():
            logger.debug("ML service not ready, skipping detection")
            return results
        
        try:
            # Get prediction
            prediction = self.ml_service.predict_observation(observation)
            
            if not prediction:
                return results

            # A failed prediction (bad input, model error) is not a detection
            if prediction.status != InferenceStatus.SUCCESS:
                logger.debug("ML prediction failed", error=prediction.error)
                return results

            # Benign traffic is not a security event
            if str(prediction.prediction).strip().lower() == "benign":
                return results
            
            # Check confidence threshold
            if prediction.confidence is not None:
                if prediction.confidence < self.confidence_threshold:
                    logger.debug(
                        "ML prediction below confidence threshold",
                        confidence=prediction.confidence,
                        threshold=self.confidence_threshold,
                    )
                    return results
            
            # Determine severity
            severity = self.classification_to_severity.get(
                prediction.prediction,
                Severity.MEDIUM,
            )
            
            # Map to attack category
            attack_category = self._prediction_to_attack_category(prediction.prediction)
            
            # Create detection result
            result = DetectionResult(
                detected=True,
                detector_name=self.name,
                detector_version=self.version,
                # Event time is when the flow was observed, not when it was processed
                detection_time=observation.timestamp,
                event_type=(EventType.BRUTE_FORCE
                            if "brute" in str(prediction.prediction).lower()
                            else EventType.ANOMALY),
                severity=severity,
                confidence=prediction.confidence or 0.5,
                description=f"ML detection: {prediction.prediction}",
                source_ip=observation.source_ip,
                destination_ip=observation.destination_ip,
                source_port=observation.source_port,
                destination_port=observation.destination_port,
                protocol=observation.protocol.value if observation.protocol else None,
                attack_category=attack_category,
                evidence={
                    "ml_prediction": prediction.prediction,
                    "ml_confidence": prediction.confidence,
                    "model_name": prediction.model_name,
                    "model_version": prediction.model_version,
                    "probabilities": prediction.raw_probabilities,
                },
                reason_codes=[f"ML_{prediction.prediction.upper()}"],
            )
            
            results.append(result)
            
            logger.info(
                "ML detection produced",
                prediction=prediction.prediction,
                confidence=prediction.confidence,
                severity=severity.value,
            )
            
        except Exception as e:
            logger.error("ML detection failed", error=str(e), exc_info=True)
        
        return results
    
    def _prediction_to_attack_category(self, prediction: str) -> Optional[AttackCategory]:
        """Map prediction to attack category."""
        mapping = {
            "PortScan": AttackCategory.RECONNAISSANCE,
            "BruteForce": AttackCategory.CREDENTIAL_ACCESS,
            "FTP-BruteForce": AttackCategory.CREDENTIAL_ACCESS,
            "SSH-Bruteforce": AttackCategory.CREDENTIAL_ACCESS,
            "DDoS": AttackCategory.IMPACT,
            "Infiltration": AttackCategory.INITIAL_ACCESS,
            "WebAttack": AttackCategory.EXECUTION,
            "Bot": AttackCategory.COMMAND_AND_CONTROL,
            "Malware": AttackCategory.EXECUTION,
        }
        return mapping.get(prediction, AttackCategory.UNKNOWN)
    
    def get_config_schema(self) -> Dict[str, Any]:
        """Get detector configuration schema."""
        return {
            "type": "object",
            "properties": {
                "confidence_threshold": {
                    "type": "number",
                    "minimum": 0.0,
                    "maximum": 1.0,
                    "default": 0.5,
                },
                "enabled": {"type": "boolean", "default": True},
            },
        }
    
    def get_metadata(self) -> Dict[str, Any]:
        """Get detector metadata."""
        return {
            "name": self.name,
            "version": self.version,
            "enabled": self.enabled,
            "type": self.detector_type.value,
            "description": self.description,
            "ml_service_ready": bool(self.ml_service and self.ml_service.is_ready()),
        }
