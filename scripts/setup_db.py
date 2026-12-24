#!/usr/bin/env python3
"""Database setup script for development."""

import sys
import os
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from backend.app.database.session import engine, init_db
from backend.app.config import get_settings
from backend.app.core.logging import configure_logging, get_logger


def main():
    """Initialize database."""
    settings = get_settings()
    configure_logging(settings)
    logger = get_logger(__name__)
    
    logger.info("Initializing database...")
    logger.info(f"Database URL: {settings.DATABASE_URL}")
    
    try:
        init_db()
        logger.info("Database initialized successfully")
    except Exception as e:
        logger.error(f"Database initialization failed: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
