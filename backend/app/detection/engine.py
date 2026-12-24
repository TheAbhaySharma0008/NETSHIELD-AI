"""Detection engine for orchestrating detectors."""

from typing import Optional, List, Dict, Any
from datetime import datetime, timezone
import time

from backend.app.detection.base import BaseDetector, DetectionResult, DetectorType
from backend.app.detection.models import NetworkObservation
from backend.app.detection.registry import DetectorRegistry
from backend.app.services.event_service import EventService
from backend.app.services.research_logging_service import research_logger, PipelineTimer
from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class DetectionEngine:
    """
    Orchestrates detection execution.
    
    Manages detector lifecycle, execution, and event conversion.
    Isolates detector failures to prevent cascading issues.
    """
    
    def __init__(
        self,
        registry: Optional[DetectorRegistry] = None,
        event_service: Optional[EventService] = None,
        correlation_service=None,
        incident_service=None,
        risk_service=None,
    ):
        """
        Initialize detection engine.
        
        Args:
            registry: Detector registry (uses singleton if None)
            event_service: Event service for persistence
            correlation_service: Correlation service for event correlation
            incident_service: Incident service for incident creation
            risk_service: Risk service for risk assessment
        """
        self.registry = registry or DetectorRegistry()
        self.event_service = event_service
        self.correlation_service = correlation_service
        self.incident_service = incident_service
        self.risk_service = risk_service
        self._is_running = True  # Auto-start: tests use engine directly without lifecycle management
        self._stats = {
            "observations_processed": 0,
            "detections_produced": 0,
            "errors": 0,
            "start_time": None,
        }
    
    def start(self) -> None:
        """Start the detection engine."""
        logger.info("Detection engine starting")
        self._is_running = True
        self._stats["start_time"] = datetime.now(timezone.utc)
        logger.info("Detection engine started")
    
    def stop(self) -> None:
        """Stop the detection engine."""
        logger.info("Detection engine stopping")
        self._is_running = False
        logger.info("Detection engine stopped")
    
    def process_observation(
        self,
        observation: NetworkObservation,
    ) -> List[DetectionResult]:
        """
        Process an observation through all detectors.
        
        Args:
            observation: Network observation to process
            
        Returns:
            List[DetectionResult]: All detection results
            
        Raises:
            DetectorExecutionError: If a detector fails critically
        """
        if not self._is_running:
            logger.warning("Detection engine not running, skipping processing")
            return []
        
        results: List[DetectionResult] = []
        detectors = self.registry.get_all(enabled_only=True)
        start_time = time.time()
        
        self._stats["observations_processed"] += 1
        
        logger.debug(
            "Processing observation through detectors",
            detector_count=len(detectors),
            source_ip=observation.source_ip,
            dest_ip=observation.destination_ip,
        )
        
        for detector in detectors:
            try:
                # Run detector
                detector_results = detector.detect(observation)
                
                # Track detections
                for result in detector_results:
                    if result.detected:
                        self._stats["detections_produced"] += 1
                        results.append(result)
                        
                        # Persist detection
                        self._persist_detection(detector, result)
            
            except Exception as e:
                self._stats["errors"] += 1
                logger.error(
                    "Detector execution failed",
                    detector=detector.name,
                    error=str(e),
                    exc_info=True,
                )
                # Continue with other detectors
                continue
        
        # Log research metrics
        latency_ms = (time.time() - start_time) * 1000
        research_logger.log_detection_stage(
            detector_name="multiple",
            observation_count=1,
            detection_count=len(results),
            latency_ms=latency_ms,
        )
        
        return results
    
    def _persist_detection(self, detector: BaseDetector, result: DetectionResult) -> None:
        """
        Persist a detection result as a SecurityEvent and trigger correlation pipeline.
        
        Args:
            detector: Detector that produced the result
            result: Detection result to persist
        """
        try:
            if result.detected and self.event_service:
                # Convert to event
                event = detector.to_event(result)
                if event:
                    # Persist via event service
                    created = self.event_service.create_event_from_domain(event)
                    logger.debug(
                        "Detection persisted as event",
                        event_id=created.event_id,
                        detector=detector.name,
                    )
                    
                    # Trigger correlation pipeline if services are available
                    if self.correlation_service:
                        try:
                            correlation_group = self.correlation_service.process_event(created)
                            if correlation_group:
                                logger.info(
                                    "Event correlated",
                                    event_id=created.event_id,
                                    group_id=correlation_group.id,
                                    event_count=correlation_group.event_count,
                                )
                                
                                # Trigger incident creation if correlation produced a group
                                if self.incident_service:
                                    try:
                                        # Get events in the correlation group
                                        group_events = self.correlation_service.get_group_events(correlation_group.id)
                                        
                                        # Process correlation group to create/update incident
                                        incident = self.incident_service.process_correlation_group(
                                            group=correlation_group,
                                            events=group_events,
                                        )
                                        
                                        if incident:
                                            logger.info(
                                                "Incident created/updated",
                                                incident_id=incident.id,
                                                group_id=correlation_group.id,
                                                status=incident.status.value,
                                            )
                                            
                                            # Assess risk for the new incident, and again whenever new
                                            # events are attached, so the stored score follows the incident.
                                            if self.risk_service:
                                                try:
                                                    risk_assessment = self.risk_service.calculate_risk(incident.id, force=True)
                                                    if risk_assessment:
                                                        logger.info(
                                                            "Risk assessment calculated",
                                                            incident_id=incident.id,
                                                            risk_score=risk_assessment.risk_score,
                                                            risk_level=risk_assessment.risk_level.value,
                                                        )
                                                except Exception as risk_error:
                                                    logger.warning(
                                                        "Risk assessment failed",
                                                        incident_id=incident.id,
                                                        error=str(risk_error),
                                                    )
                                    except Exception as incident_error:
                                        logger.warning(
                                            "Incident creation failed",
                                            group_id=correlation_group.id,
                                            error=str(incident_error),
                                        )
                        except Exception as correlation_error:
                            logger.warning(
                                "Correlation failed",
                                event_id=created.event_id,
                                error=str(correlation_error),
                            )
        except Exception as e:
            logger.error(
                "Failed to persist detection",
                detector=detector.name,
                error=str(e),
                exc_info=True,
            )
    
    def process_batch(
        self,
        observations: List[NetworkObservation],
    ) -> List[DetectionResult]:
        """
        Process a batch of observations.
        
        Args:
            observations: List of observations to process
            
        Returns:
            List[DetectionResult]: All detection results
        """
        all_results: List[DetectionResult] = []
        
        for observation in observations:
            results = self.process_observation(observation)
            all_results.extend(results)
        
        return all_results
    
    def get_status(self) -> Dict[str, Any]:
        """
        Get engine status.
        
        Returns:
            Dict[str, Any]: Engine status information
        """
        detectors = self.registry.get_all(enabled_only=False)
        
        return {
            "is_running": self._is_running,
            "total_detectors": len(detectors),
            "enabled_detectors": len([d for d in detectors if d.enabled]),
            "observations_processed": self._stats["observations_processed"],
            "detections_produced": self._stats["detections_produced"],
            "errors": self._stats["errors"],
            "start_time": self._stats["start_time"].isoformat() if self._stats["start_time"] else None,
            "detectors": [
                {
                    "name": d.name,
                    "version": d.version,
                    "enabled": d.enabled,
                    "type": d.detector_type.value if hasattr(d, 'detector_type') else "unknown",
                }
                for d in detectors
            ],
        }
