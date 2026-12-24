"""FastAPI application factory and entry point."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from backend.app.api.routes import health, events, incidents, correlations, risk, auth, users, audit, realtime, agents, detectors, ml, response_recommendations, simulate
from backend.app.api.middleware.rate_limit import RateLimitMiddleware
from backend.app.config import get_settings
from backend.app.core.logging import configure_logging, get_logger
from backend.app.core.exceptions import add_exception_handlers
from backend.app.core.security import SecurityHeadersMiddleware
from backend.app.lifespan import lifespan


def create_app() -> FastAPI:
    """Application factory for NetShield AI."""
    settings = get_settings()
    configure_logging(settings)

    logger = get_logger(__name__)
    logger.info("Initializing NetShield AI application", version=settings.APP_VERSION)

    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="NetShield AI - Cybersecurity Monitoring and Threat-Analysis Platform",
        lifespan=lifespan,
        docs_url="/docs" if settings.APP_ENV != "production" else None,
        redoc_url="/redoc" if settings.APP_ENV != "production" else None,
        openapi_url="/openapi.json" if settings.APP_ENV != "production" else None,
    )

    # Security headers middleware
    app.add_middleware(SecurityHeadersMiddleware)

    # Trusted host middleware (production only)
    if settings.APP_ENV == "production":
        app.add_middleware(
            TrustedHostMiddleware,
            allowed_hosts=settings.ALLOWED_HOSTS or [],
        )

    # Rate limiting (skip in test)
    if settings.APP_ENV != "testing":
        app.add_middleware(
            RateLimitMiddleware,
            rate_limit=settings.RATE_LIMIT_REQUESTS,
            window_seconds=settings.RATE_LIMIT_WINDOW,
        )

    # Configure CORS
    _configure_cors(app, settings)

    # Add exception handlers
    add_exception_handlers(app)

    # Register routes
    app.include_router(health.router, prefix="/api/v1", tags=["health"])
    app.include_router(auth.router, prefix="/api/v1", tags=["auth"])
    app.include_router(events.router, prefix="/api/v1", tags=["events"])
    app.include_router(incidents.router, prefix="/api/v1", tags=["incidents"])
    app.include_router(correlations.router, prefix="/api/v1", tags=["correlations"])
    app.include_router(risk.router, prefix="/api/v1", tags=["risk"])
    app.include_router(users.router, prefix="/api/v1", tags=["users"])
    app.include_router(audit.router, prefix="/api/v1", tags=["audit"])
    app.include_router(realtime.router, prefix="/api/v1", tags=["realtime"])
    app.include_router(agents.router, prefix="/api/v1", tags=["agents"])
    app.include_router(detectors.router, prefix="/api/v1", tags=["detectors"])
    app.include_router(ml.router, prefix="/api/v1", tags=["ml"])
    app.include_router(response_recommendations.router, prefix="/api/v1/response-recommendations", tags=["response-recommendations"])
    app.include_router(simulate.router, prefix="/api/v1", tags=["simulation"])

    _mount_dashboard(app)

    logger.info("Application initialized successfully")
    return app


def _mount_dashboard(app: FastAPI) -> None:
    """Serve the built React dashboard (frontend/dist) at / when it exists.

    API routes are registered first, so /api/v1/*, /docs and /openapi.json keep
    working. Any other path returns index.html so React Router can handle it.
    """
    from pathlib import Path
    from fastapi.responses import FileResponse, JSONResponse

    logger = get_logger(__name__)

    dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    index = dist / "index.html"
    if not index.is_file():
        logger.info("Dashboard build not found; serving API only", path=str(dist))
        return

    @app.get("/{full_path:path}", include_in_schema=False)
    async def dashboard(full_path: str):
        if full_path.startswith(("api/", "docs", "redoc", "openapi.json")):
            return JSONResponse({"detail": "Not Found"}, status_code=404)
        candidate = (dist / full_path).resolve()
        if full_path and candidate.is_file() and dist.resolve() in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(index)

    logger.info("Dashboard mounted", path=str(dist))


def _configure_cors(app: FastAPI, settings) -> None:
    """Configure CORS based on environment."""
    if settings.APP_ENV == "development":
        app.add_middleware(
            CORSMiddleware,
            allow_origins=["http://localhost:3000", "http://localhost:5173"],
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH"],
            allow_headers=["Authorization", "Content-Type"],
        )
    elif settings.CORS_ALLOWED_ORIGINS:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.CORS_ALLOWED_ORIGINS,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH"],
            allow_headers=["Authorization", "Content-Type"],
        )
    # In production with no allowed origins, CORS is effectively disabled


app = create_app()
