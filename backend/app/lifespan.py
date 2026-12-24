"""Application lifespan events."""

from contextlib import asynccontextmanager
from fastapi import FastAPI

from backend.app.core.logging import get_logger
from backend.app.database.session import engine
from backend.app.config import get_settings

logger = get_logger(__name__)

# Global references for cleanup
_capture_service = None
_detection_engine = None
_correlation_service = None
_incident_service = None
_risk_service = None
_agent_service = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Handle application startup and shutdown events."""
    global _capture_service, _detection_engine, _correlation_service, _incident_service, _risk_service, _agent_service
    
    settings = get_settings()

    # Startup
    logger.info("Starting NetShield AI application")

    # Test database connection
    try:
        with engine.connect() as conn:
            logger.info("Database connection verified")
    except Exception as e:
        logger.error("Failed to connect to database", error=str(e))
        raise

    # Initialize detection and capture if configured
    if settings.APP_ENV != "testing":
        try:
            from backend.app.detection import DetectionEngine, DetectorRegistry
            from backend.app.services.event_service import EventService
            from backend.app.database.repositories import SecurityEventRepository
            from backend.app.services.packet_ingestion_service import PacketIngestionService
            from backend.app.capture import CaptureConfig
            
            # Get database session
            from backend.app.database.session import SessionLocal
            
            # Initialize services
            db = SessionLocal()
            try:
                repository = SecurityEventRepository(db)
                event_service = EventService(repository)
                
                # Initialize correlation service
                from backend.app.correlation.service import CorrelationService
                from backend.app.correlation.config import CorrelationConfig
                from backend.app.database.repositories import CorrelationRepository
                correlation_config = CorrelationConfig.from_env()
                correlation_repository = CorrelationRepository(db)
                _correlation_service = CorrelationService(
                    config=correlation_config,
                    event_repository=repository,
                    correlation_repository=correlation_repository,
                )
                logger.info("Correlation service initialized")
                
                # Initialize incident service
                from backend.app.incidents.service import IncidentService
                from backend.app.incidents.config import IncidentConfig
                from backend.app.database.repositories import IncidentRepository
                incident_config = IncidentConfig.from_env()
                incident_repository = IncidentRepository(db)
                _incident_service = IncidentService(
                    config=incident_config,
                    incident_repository=incident_repository,
                    event_repository=repository,
                )
                logger.info("Incident service initialized")
                
                # Initialize risk service
                from backend.app.risk.service import RiskService
                from backend.app.risk.config import RiskConfig
                from backend.app.database.repositories import RiskRepository
                risk_config = RiskConfig.from_env()
                risk_repository = RiskRepository(db)
                _risk_service = RiskService(
                    config=risk_config,
                    risk_repository=risk_repository,
                    incident_repository=incident_repository,
                    event_repository=repository,
                )
                logger.info("Risk service initialized")
                
                # Initialize agent service
                from backend.app.agents import AgentService, AgentConfig
                from backend.app.database.repositories import AgentRepository
                from backend.app.services.audit_service import AuditService
                from backend.app.services.response_recommendation_service import ResponseRecommendationService
                from backend.app.database.repositories.response_recommendation_repository import ResponseRecommendationRepository
                agent_config = AgentConfig.from_env()
                agent_repository = AgentRepository(db)
                from backend.app.database.repositories.audit_repository import AuditRepository
                # Agent activity must go to the audit log table, not the security-event repository
                audit_service = AuditService(repository=AuditRepository(db))
                response_recommendation_repository = ResponseRecommendationRepository(db)
                response_recommendation_service = ResponseRecommendationService(response_recommendation_repository)
                from backend.app.agents.provider_factory import create_agent_provider
                _agent_service = AgentService(
                    config=agent_config,
                    provider=create_agent_provider(),
                    repository=agent_repository,
                    audit_service=audit_service,
                    response_recommendation_service=response_recommendation_service,
                )
                logger.info("Agent service initialized")
                
                # ML service: load the trained model from ai/models/ so the
                # ML Status page and the ML detector have a model to use.
                try:
                    import os
                    from pathlib import Path
                    from backend.app.ml.config import MLConfig
                    from backend.app.ml.registry import MLRegistry
                    from backend.app.ml.service import MLService
                    models_root = Path(__file__).resolve().parents[2] / "ai" / "models"
                    # Prefer the paper's Decision Tree (scripts/ml/export_paper_model.py,
                    # verified against the paper's results); fall back to the older
                    # Random Forest in ai/models/ if it has not been exported.
                    paper_dir = models_root / "decision_tree"
                    models_dir = paper_dir if (paper_dir / "model.pkl").exists() else models_root
                    if models_dir == paper_dir:
                        os.environ.setdefault("ML_MODEL_NAME", "decision-tree-cicids2018")
                        os.environ.setdefault("ML_MODEL_VERSION", "paper-1.0")
                    defaults = {
                        "ML_MODEL_PATH": models_dir / "model.pkl",
                        "ML_ENCODER_PATH": models_dir / "encoder.pkl",
                        "ML_FEATURE_SCHEMA_PATH": models_dir / "features.json",
                    }
                    for key, path in defaults.items():
                        if not os.getenv(key) and path.exists():
                            os.environ[key] = str(path)
                    # The bundled model is the project's own artifact; loading
                    # pickles from elsewhere still needs ML_ALLOW_PICKLE=true.
                    os.environ.setdefault("ML_ALLOW_PICKLE", "true" if (models_dir / "model.pkl").exists() else "false")
                    registry_ml = MLRegistry()
                    if registry_ml.get_default() is None:
                        ml_service = MLService(MLConfig.from_env())
                        if ml_service.initialize():
                            registry_ml.register("netshield-ml", ml_service)
                            logger.info("ML model loaded", path=os.environ.get("ML_MODEL_PATH"))
                except Exception as ml_error:
                    logger.warning("ML model could not be loaded", error=str(ml_error))

                # Detection engine (now with pipeline services)
                registry = DetectorRegistry()
                _detection_engine = DetectionEngine(
                    registry=registry,
                    event_service=event_service,
                    correlation_service=_correlation_service,
                    incident_service=_incident_service,
                    risk_service=_risk_service,
                )
                _detection_engine.start()
                
                # Register detectors
                from backend.app.detection.detectors import PortScanDetector, BruteForceDetector
                # Defaults (1 port, 30 s) are the shipped values evaluated in the paper;
                # PORT_SCAN_THRESHOLD lets a live-capture demo use e.g. 10 ports.
                import os
                registry.register(PortScanDetector(
                    port_threshold=int(os.getenv("PORT_SCAN_THRESHOLD", "1")),
                    time_window_seconds=int(os.getenv("PORT_SCAN_WINDOW_SECONDS", "30")),
                ))
                registry.register(BruteForceDetector())

                # ML detector: classifies CICFlowMeter flow records with the
                # loaded model. Live single packets carry no flow record and
                # are skipped by it.
                try:
                    from backend.app.ml.registry import MLRegistry
                    from backend.app.ml.detector import MLDetector
                    ml_default = MLRegistry().get_default()
                    if ml_default is not None and ml_default.is_ready():
                        registry.register(MLDetector(
                            ml_service=ml_default,
                            confidence_threshold=ml_default.config.confidence_threshold,
                        ))
                except Exception as ml_det_error:
                    logger.warning("ML detector not registered", error=str(ml_det_error))
                
                logger.info("Detectors registered", count=len(registry.get_all()))
                
                # Packet ingestion
                if settings.CAPTURE_ENABLED:
                    capture_config = CaptureConfig.from_env()
                    _capture_service = PacketIngestionService(
                        capture_config=capture_config,
                        detection_engine=_detection_engine,
                        event_service=event_service,
                    )
                    _capture_service.start()
                    logger.info("Packet ingestion started", interface=capture_config.interface)
            finally:
                db.close()
                
        except Exception as e:
            logger.warning("Failed to initialize detection/capture", error=str(e))

    # Start the realtime event bus. It was never started, so every live event
    # was dropped ("Event bus not running") and the dashboard showed "Stopped".
    from backend.app.realtime.event_bus import event_bus
    event_bus.start()

    yield

    # Shutdown
    logger.info("Shutting down NetShield AI application")
    event_bus.stop()
    
    # Stop capture
    if _capture_service:
        try:
            _capture_service.stop()
            logger.info("Packet ingestion stopped")
        except Exception as e:
            logger.warning("Error stopping capture", error=str(e))
    
    # Stop detection engine
    if _detection_engine:
        try:
            _detection_engine.stop()
            logger.info("Detection engine stopped")
        except Exception as e:
            logger.warning("Error stopping detection engine", error=str(e))
    
    # Note: Correlation, incident, risk, and agent services are stateless
    # and don't require explicit shutdown
    
    # Close database
    engine.dispose()
    logger.info("Database connections closed")
