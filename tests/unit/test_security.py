"""Tests for security utilities."""

import pytest
import secrets

from backend.app.core.security import (
    verify_secret_key_secure,
    generate_secure_id,
    secure_compare,
    validate_ip,
    validate_ipv4,
    validate_ipv6,
    validate_port,
    normalize_ip,
)
from backend.app.config import get_settings


class TestSecretKeyValidation:
    """Test SECRET_KEY validation."""

    def test_verify_secret_key_secure_development(self):
        """Test development allows any secret key."""
        # In development, verify_secret_key_secure should pass
        assert verify_secret_key_secure() is True

    def test_verify_secret_key_secure_production_valid(self):
        """Test production with valid secret key."""
        valid_key = secrets.token_hex(32)
        with patch.dict(os.environ, {
            "APP_ENV": "production",
            "SECRET_KEY": valid_key,
        }):
            # Reload config to pick up changes
            from backend.app.config import get_settings
            get_settings.cache_clear()
            assert verify_secret_key_secure() is True

    def test_verify_secret_key_secure_production_missing(self):
        """Test production with missing secret key."""
        with patch.dict(os.environ, {
            "APP_ENV": "production",
        }):
            from backend.app.config import get_settings
            get_settings.cache_clear()
            with pytest.raises(ValueError, match="SECRET_KEY is required"):
                verify_secret_key_secure()

    def test_verify_secret_key_secure_production_default(self):
        """Test production with default secret key."""
        with patch.dict(os.environ, {
            "APP_ENV": "production",
            "SECRET_KEY": "CHANGE_ME_IN_PRODUCTION",
        }):
            from backend.app.config import get_settings
            get_settings.cache_clear()
            with pytest.raises(ValueError, match="must be changed from default"):
                verify_secret_key_secure()

    def test_verify_secret_key_secure_production_too_short(self):
        """Test production with too short secret key."""
        with patch.dict(os.environ, {
            "APP_ENV": "production",
            "SECRET_KEY": "short",
        }):
            from backend.app.config import get_settings
            get_settings.cache_clear()
            with pytest.raises(ValueError, match="at least 32 bytes"):
                verify_secret_key_secure()


class TestIdGeneration:
    """Test secure ID generation."""

    def test_generate_secure_id_default_length(self):
        """Test generate_secure_id with default length."""
        id1 = generate_secure_id()
        assert len(id1) == 64  # 32 bytes = 64 hex chars
        assert isinstance(id1, str)

    def test_generate_secure_id_custom_length(self):
        """Test generate_secure_id with custom length."""
        id1 = generate_secure_id(16)
        assert len(id1) == 32  # 16 bytes = 32 hex chars

    def test_generate_secure_id_uniqueness(self):
        """Test generate_secure_id generates unique values."""
        ids = [generate_secure_id() for _ in range(100)]
        assert len(set(ids)) == 100

    def test_generate_secure_id_cryptographic_quality(self):
        """Test generate_secure_id produces cryptographically random values."""
        # Just verify it looks random and is not sequential
        ids = [generate_secure_id() for _ in range(10)]
        for i, id_val in enumerate(ids):
            assert id_val != f"{i:064x}"


class TestSecureCompare:
    """Test constant-time comparison."""

    def test_secure_compare_equal(self):
        """Test secure_compare with equal strings."""
        assert secure_compare("test", "test") is True

    def test_secure_compare_not_equal(self):
        """Test secure_compare with different strings."""
        assert secure_compare("test", "test2") is False

    def test_secure_compare_empty(self):
        """Test secure_compare with empty strings."""
        assert secure_compare("", "") is True
        assert secure_compare("", "a") is False

    def test_secure_compare_different_lengths(self):
        """Test secure_compare with different lengths."""
        assert secure_compare("a", "ab") is False


class TestIPValidation:
    """Test IP address validation."""

    def test_validate_ip_valid_ipv4(self):
        """Test valid IPv4 addresses."""
        valid_ips = [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1",
            "127.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
        ]
        for ip in valid_ips:
            assert validate_ip(ip) is True

    def test_validate_ip_valid_ipv6(self):
        """Test valid IPv6 addresses."""
        valid_ips = [
            "::1",
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
            "2001:db8:85a3::8a2e:370:7334",
            "::",
            "fe80::1",
            "ff02::1",
        ]
        for ip in valid_ips:
            assert validate_ip(ip) is True

    def test_validate_ip_invalid(self):
        """Test invalid IP addresses."""
        invalid_ips = [
            "256.256.256.256",
            "192.168.1",
            "192.168.1.1.1",
            "not-an-ip",
            "",
            "::g",
            "2001:db8::1::1",
            "1234::1234::1234",
        ]
        for ip in invalid_ips:
            assert validate_ip(ip) is False

    def test_validate_ipv4_valid(self):
        """Test valid IPv4 addresses."""
        valid_ips = ["192.168.1.1", "10.0.0.1", "127.0.0.1", "0.0.0.0"]
        for ip in valid_ips:
            assert validate_ipv4(ip) is True

    def test_validate_ipv4_invalid(self):
        """Test invalid IPv4 addresses."""
        invalid_ips = ["::1", "2001:db8::1", "256.256.256.256", "not-an-ip"]
        for ip in invalid_ips:
            assert validate_ipv4(ip) is False

    def test_validate_ipv6_valid(self):
        """Test valid IPv6 addresses."""
        valid_ips = ["::1", "2001:db8::1", "fe80::1", "ff02::1"]
        for ip in valid_ips:
            assert validate_ipv6(ip) is True

    def test_validate_ipv6_invalid(self):
        """Test invalid IPv6 addresses."""
        invalid_ips = ["192.168.1.1", "10.0.0.1", "not-an-ip", "::g"]
        for ip in invalid_ips:
            assert validate_ipv6(ip) is False


class TestPortValidation:
    """Test port number validation."""

    def test_validate_port_valid(self):
        """Test valid ports."""
        valid_ports = [0, 1, 80, 443, 1024, 65535]
        for port in valid_ports:
            assert validate_port(port) is True

    def test_validate_port_invalid(self):
        """Test invalid ports."""
        invalid_ports = [-1, 65536, 100000, -100]
        for port in invalid_ports:
            assert validate_port(port) is False


class TestIPNormalization:
    """Test IP address normalization."""

    def test_normalize_ip_valid_ipv4(self):
        """Test normalization of valid IPv4 addresses."""
        assert normalize_ip("192.168.1.1") == "192.168.1.1"
        assert normalize_ip("127.0.0.1") == "127.0.0.1"
        assert normalize_ip("0.0.0.0") == "0.0.0.0"

    def test_normalize_ip_valid_ipv6(self):
        """Test normalization of valid IPv6 addresses."""
        assert normalize_ip("::1") == "::1"
        assert normalize_ip("2001:db8:85a3::8a2e:370:7334") == "2001:db8:85a3::8a2e:370:7334"

    def test_normalize_ip_invalid(self):
        """Test normalization of invalid IP addresses."""
        assert normalize_ip("256.256.256.256") is None
        assert normalize_ip("not-an-ip") is None
        assert normalize_ip("") is None


# Required import for patching
import os
from unittest.mock import patch
