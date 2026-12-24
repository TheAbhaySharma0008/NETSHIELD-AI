"""Tests for configuration module."""

import os
import pytest
import secrets
from unittest.mock import patch

from backend.app.config import Settings, get_settings


class TestSettings:
    """Test configuration settings."""

    def test_default_settings(self):
        """Test default settings values."""
        with patch.dict(os.environ, {}, clear=True):
            settings = Settings()
            assert settings.APP_NAME == "NETSHIELD_AI"
            assert settings.APP_VERSION == "0.1.0"
            assert settings.APP_ENV == "development"
            assert settings.DEBUG is True
            assert settings.HOST == "0.0.0.0"
            assert settings.PORT == 8000
            assert settings.DATABASE_URL == "sqlite:///./netshield_ai.db"
            assert settings.DATABASE_ECHO is False
            assert settings.LOG_LEVEL == "INFO"
            assert settings.LOG_FORMAT == "json"
            assert settings.CORS_ALLOWED_ORIGINS is None
            # SECRET_KEY should be auto-generated in development
            assert settings.SECRET_KEY != "CHANGE_ME_IN_PRODUCTION"
            assert len(settings.SECRET_KEY) >= 64  # 32 bytes hex = 64 chars

    def test_settings_from_env(self):
        """Test settings loaded from environment."""
        with patch.dict(os.environ, {
            "APP_NAME": "TEST_APP",
            "APP_VERSION": "1.0.0",
            "APP_ENV": "production",
            "DEBUG": "false",
            "HOST": "127.0.0.1",
            "PORT": "9000",
            "DATABASE_URL": "postgresql://test:test@localhost/test",
            "DATABASE_ECHO": "true",
            "LOG_LEVEL": "DEBUG",
            "LOG_FORMAT": "console",
            "SECRET_KEY": "this-is-a-very-secure-secret-key-that-is-long-enough",
            "CORS_ALLOWED_ORIGINS": "https://example.com,https://test.com",
        }):
            settings = Settings()
            assert settings.APP_NAME == "TEST_APP"
            assert settings.APP_VERSION == "1.0.0"
            assert settings.APP_ENV == "production"
            assert settings.DEBUG is False
            assert settings.HOST == "127.0.0.1"
            assert settings.PORT == 9000
            assert settings.DATABASE_URL == "postgresql://test:test@localhost/test"
            assert settings.DATABASE_ECHO is True
            assert settings.LOG_LEVEL == "DEBUG"
            assert settings.LOG_FORMAT == "console"
            assert settings.SECRET_KEY == "this-is-a-very-secure-secret-key-that-is-long-enough"
            assert settings.CORS_ALLOWED_ORIGINS == ["https://example.com", "https://test.com"]

    def test_invalid_app_env(self):
        """Test invalid APP_ENV raises validation error."""
        with patch.dict(os.environ, {"APP_ENV": "invalid"}):
            with pytest.raises(ValueError, match="APP_ENV must be one of"):
                Settings()

    def test_production_secret_key_missing(self):
        """Test production requires SECRET_KEY."""
        with patch.dict(os.environ, {"APP_ENV": "production"}):
            with pytest.raises(ValueError, match="SECRET_KEY must be changed from default"):
                Settings()

    def test_production_secret_key_default(self):
        """Test production rejects default SECRET_KEY."""
        with patch.dict(os.environ, {
            "APP_ENV": "production",
            "SECRET_KEY": "CHANGE_ME_IN_PRODUCTION",
        }):
            with pytest.raises(ValueError, match="SECRET_KEY must be changed from default"):
                Settings()

    def test_production_secret_key_too_short(self):
        """Test production requires minimum SECRET_KEY length."""
        with patch.dict(os.environ, {
            "APP_ENV": "production",
            "SECRET_KEY": "short",
        }):
            with pytest.raises(ValueError, match="SECRET_KEY must be at least 32 bytes"):
                Settings()

    def test_production_secret_key_valid(self):
        """Test production accepts valid SECRET_KEY."""
        valid_key = secrets.token_hex(32)
        with patch.dict(os.environ, {
            "APP_ENV": "production",
            "SECRET_KEY": valid_key,
        }):
            settings = Settings()
            assert settings.SECRET_KEY == valid_key

    def test_development_auto_generates_secret(self):
        """Test development auto-generates SECRET_KEY."""
        with patch.dict(os.environ, {"APP_ENV": "development"}):
            settings = Settings()
            assert settings.SECRET_KEY != "CHANGE_ME_IN_PRODUCTION"
            assert len(settings.SECRET_KEY) >= 64

    def test_cors_allowed_origins_parsing(self):
        """Test CORS_ALLOWED_ORIGINS parsing."""
        with patch.dict(os.environ, {
            "CORS_ALLOWED_ORIGINS": "http://localhost:3000,http://localhost:5173,https://example.com",
        }):
            settings = Settings()
            assert settings.CORS_ALLOWED_ORIGINS == [
                "http://localhost:3000",
                "http://localhost:5173",
                "https://example.com",
            ]

    def test_cors_allowed_origins_empty(self):
        """Test empty CORS_ALLOWED_ORIGINS."""
        with patch.dict(os.environ, {"CORS_ALLOWED_ORIGINS": ""}):
            settings = Settings()
            assert settings.CORS_ALLOWED_ORIGINS == []

    def test_cors_allowed_origins_none(self):
        """Test CORS_ALLOWED_ORIGINS not set."""
        with patch.dict(os.environ, {}, clear=True):
            settings = Settings()
            assert settings.CORS_ALLOWED_ORIGINS is None

    def test_get_settings_caching(self):
        """Test get_settings returns cached instance."""
        settings1 = get_settings()
        settings2 = get_settings()
        assert settings1 is settings2

    def test_settings_extra_ignored(self):
        """Test extra environment variables are ignored."""
        with patch.dict(os.environ, {"UNKNOWN_SETTING": "value"}):
            settings = Settings()
            assert not hasattr(settings, "UNKNOWN_SETTING")
