"""Configuration settings for issuer-simulator loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    """Runtime configuration for issuer-simulator."""

    tcp_host: str = os.getenv("ISSUER_TCP_HOST", "0.0.0.0")
    tcp_port: int = int(os.getenv("ISSUER_TCP_PORT", "8583"))
    http_host: str = os.getenv("ISSUER_HTTP_HOST", "0.0.0.0")
    http_port: int = int(os.getenv("ISSUER_HTTP_PORT", "8003"))

    hsm_base_url: str = os.getenv("HSM_BASE_URL", "https://token-vault-hsm:8443")
    hsm_service_token: str = os.getenv("HSM_SERVICE_TOKEN", "")
    hsm_tls_verify: bool = os.getenv("HSM_TLS_VERIFY", "false").lower() in ("1", "true", "yes")
    hsm_ca_cert: str = os.getenv("HSM_CA_CERT", "")

    mini_siem_url: str = os.getenv("MINI_SIEM_URL", "http://mini-siem:8004")
    http_timeout_seconds: float = float(os.getenv("HTTP_CLIENT_TIMEOUT", "5.0"))


def get_settings() -> Settings:
    """Return a fresh Settings instance from current environment variables."""
    return Settings()
