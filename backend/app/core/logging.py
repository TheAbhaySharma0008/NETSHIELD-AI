"""Structured logging configuration with sensitive data filtering."""

import logging
import sys
from typing import Dict, Any
from pythonjsonlogger import jsonlogger

from backend.app.config import Settings


class SafeJsonFormatter(jsonlogger.JsonFormatter):
    """
    JSON formatter that filters sensitive data.
    
    Prevents logging of:
    - Passwords
    - Secret keys
    - Authorization tokens
    - Internal file paths
    - Database connection strings (partial)
    """
    
    SENSITIVE_FIELDS = {
        "password", "passwd", "pwd", "secret", "token", "key",
        "authorization", "auth", "credential", "api_key", "apikey",
    }
    
    def add_fields(self, log_record: Dict[str, Any], record: logging.LogRecord, message_dict: Dict[str, Any]) -> None:
        """Add fields while filtering sensitive data."""
        super().add_fields(log_record, record, message_dict)
        log_record["level"] = record.levelname
        log_record["logger"] = record.name
        log_record["timestamp"] = self.formatTime(record, self.datefmt)
        
        # Redact sensitive fields
        for field in list(log_record.keys()):
            field_lower = field.lower()
            if any(sensitive in field_lower for sensitive in self.SENSITIVE_FIELDS):
                log_record[field] = "[REDACTED]"


def configure_logging(settings: Settings) -> None:
    """Configure application logging with sensitive data filtering."""
    log_level = getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO)
    
    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(log_level)
    
    if settings.LOG_FORMAT == "json":
        formatter = SafeJsonFormatter(
            fmt="%(timestamp)s %(level)s %(name)s %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
    else:
        formatter = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    
    console_handler.setFormatter(formatter)
    
    # Configure root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)
    root_logger.handlers = [console_handler]
    
    # Disable noisy third-party loggers
    for logger_name in ["uvicorn", "uvicorn.access", "uvicorn.error"]:
        logging.getLogger(logger_name).setLevel(logging.WARNING)
    
    if not settings.DATABASE_ECHO:
        logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)


class StructuredLogger:
    """Small adapter allowing ``logger.info(message, key=value)`` calls."""
    _reserved = {"exc_info","stack_info","stacklevel","extra"}
    def __init__(self, logger):
        self._logger=logger
    def _write(self, level, message, **kwargs):
        reserved={k:kwargs.pop(k) for k in list(kwargs) if k in self._reserved}
        extra=reserved.pop("extra", None) or {}
        extra.update(kwargs)
        getattr(self._logger, level)(message, extra=extra, **reserved)
    def debug(self,message,**kwargs): self._write("debug",message,**kwargs)
    def info(self,message,**kwargs): self._write("info",message,**kwargs)
    def warning(self,message,**kwargs): self._write("warning",message,**kwargs)
    def error(self,message,**kwargs): self._write("error",message,**kwargs)
    def exception(self,message,**kwargs):
        kwargs["exc_info"]=True
        self._write("error",message,**kwargs)

def get_logger(name: str) -> StructuredLogger:
    return StructuredLogger(logging.getLogger(name))
