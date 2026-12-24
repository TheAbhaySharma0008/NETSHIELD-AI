"""Research logging service for pipeline metrics."""

from typing import Optional, Dict, Any
from datetime import datetime, timezone
from uuid import uuid4
import time

from backend.app.core.logging import get_logger

logger = get_logger(__name__)


class ResearchLoggingService:
    """Service for logging structured research metrics."""
    
    def __init__(self):
        """Initialize research logging service."""
        self._enabled = True
        self._logger = get_logger("research")
    
    def log_pipeline_run(
        self,
        event_id: Optional[str] = None,
        incident_id: Optional[str] = None,
        detection_latency_ms: Optional[float] = None,
        correlation_latency_ms: Optional[float] = None,
        investigation_latency_ms: Optional[float] = None,
        risk_calculation_latency_ms: Optional[float] = None,
        policy_evaluation_latency_ms: Optional[float] = None,
        total_pipeline_latency_ms: Optional[float] = None,
        num_raw_events: int = 0,
        num_correlated_events: int = 0,
        final_risk_score: Optional[float] = None,
        final_risk_level: Optional[str] = None,
        recommendation: Optional[str] = None,
        policy_result: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        Log structured research metrics for a pipeline run.
        
        Args:
            event_id: Event ID
            incident_id: Incident ID
            detection_latency_ms: Detection stage latency in milliseconds
            correlation_latency_ms: Correlation stage latency in milliseconds
            investigation_latency_ms: Investigation stage latency in milliseconds
            risk_calculation_latency_ms: Risk calculation latency in milliseconds
            policy_evaluation_latency_ms: Policy evaluation latency in milliseconds
            total_pipeline_latency_ms: Total pipeline latency in milliseconds
            num_raw_events: Number of raw events processed
            num_correlated_events: Number of correlated events
            final_risk_score: Final risk score
            final_risk_level: Final risk level
            recommendation: Recommended action
            policy_result: Policy evaluation result
            metadata: Additional metadata
        """
        if not self._enabled:
            return
        
        log_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "run_id": str(uuid4()),
            "event_id": event_id,
            "incident_id": incident_id,
            "latencies": {
                "detection_ms": detection_latency_ms,
                "correlation_ms": correlation_latency_ms,
                "investigation_ms": investigation_latency_ms,
                "risk_calculation_ms": risk_calculation_latency_ms,
                "policy_evaluation_ms": policy_evaluation_latency_ms,
                "total_ms": total_pipeline_latency_ms,
            },
            "event_counts": {
                "raw_events": num_raw_events,
                "correlated_events": num_correlated_events,
            },
            "risk_assessment": {
                "final_score": final_risk_score,
                "final_level": final_risk_level,
            },
            "response": {
                "recommendation": recommendation,
                "policy_result": policy_result,
            },
            "metadata": metadata or {},
        }
        
        # Log as structured JSON
        self._logger.info(
            "Pipeline run metrics",
            **log_data,
        )
    
    def log_detection_stage(
        self,
        detector_name: str,
        observation_count: int,
        detection_count: int,
        latency_ms: float,
    ) -> None:
        """Log detection stage metrics."""
        if not self._enabled:
            return
        
        self._logger.info(
            "Detection stage",
            detector_name=detector_name,
            observations_processed=observation_count,
            detections_produced=detection_count,
            latency_ms=latency_ms,
        )
    
    def log_correlation_stage(
        self,
        event_id: str,
        group_id: Optional[str],
        events_in_group: int,
        latency_ms: float,
    ) -> None:
        """Log correlation stage metrics."""
        if not self._enabled:
            return
        
        self._logger.info(
            "Correlation stage",
            event_id=event_id,
            group_id=group_id,
            events_in_group=events_in_group,
            latency_ms=latency_ms,
        )
    
    def log_incident_stage(
        self,
        group_id: str,
        incident_id: str,
        incident_created: bool,
        latency_ms: float,
    ) -> None:
        """Log incident creation stage metrics."""
        if not self._enabled:
            return
        
        self._logger.info(
            "Incident stage",
            group_id=group_id,
            incident_id=incident_id,
            incident_created=incident_created,
            latency_ms=latency_ms,
        )
    
    def log_risk_stage(
        self,
        incident_id: str,
        risk_score: float,
        risk_level: str,
        confidence: float,
        latency_ms: float,
    ) -> None:
        """Log risk assessment stage metrics."""
        if not self._enabled:
            return
        
        self._logger.info(
            "Risk stage",
            incident_id=incident_id,
            risk_score=risk_score,
            risk_level=risk_level,
            confidence=confidence,
            latency_ms=latency_ms,
        )
    
    def log_investigation_stage(
        self,
        incident_id: str,
        execution_id: str,
        tool_calls_count: int,
        latency_ms: float,
    ) -> None:
        """Log investigation stage metrics."""
        if not self._enabled:
            return
        
        self._logger.info(
            "Investigation stage",
            incident_id=incident_id,
            execution_id=execution_id,
            tool_calls_count=tool_calls_count,
            latency_ms=latency_ms,
        )
    
    def log_policy_stage(
        self,
        action: str,
        policy_decision: str,
        requires_approval: bool,
        latency_ms: float,
    ) -> None:
        """Log policy evaluation stage metrics."""
        if not self._enabled:
            return
        
        self._logger.info(
            "Policy stage",
            action=action,
            policy_decision=policy_decision,
            requires_approval=requires_approval,
            latency_ms=latency_ms,
        )


class PipelineTimer:
    """Context manager for timing pipeline stages."""
    
    def __init__(self, research_logger: ResearchLoggingService, stage_name: str):
        """Initialize timer.
        
        Args:
            research_logger: Research logging service
            stage_name: Name of the stage being timed
        """
        self.research_logger = research_logger
        self.stage_name = stage_name
        self.start_time = None
        self.end_time = None
    
    def __enter__(self):
        """Start timing."""
        self.start_time = time.time()
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Stop timing and log."""
        self.end_time = time.time()
        latency_ms = (self.end_time - self.start_time) * 1000
        
        if self.research_logger._enabled:
            self.research_logger._logger.info(
                f"{self.stage_name} latency",
                stage=self.stage_name,
                latency_ms=latency_ms,
            )
        
        return False


# Global singleton instance
research_logger = ResearchLoggingService()
