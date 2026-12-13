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

    hsm_base_url: str = os.getenv("HSM_BASE_URL", "https://token-vault-hsm:8444")
    hsm_service_token: str = os.getenv("HSM_SERVICE_TOKEN", os.getenv("ORCHESTRATOR_SERVICE_TOKEN", ""))
    hsm_ca_cert: str = os.getenv("HSM_CA_CERT", "/certs/ca.crt")
    hsm_client_cert: str = os.getenv("HSM_CLIENT_CERT", "/certs/issuer-simulator.crt")
    hsm_client_key: str = os.getenv("HSM_CLIENT_KEY", "/certs/issuer-simulator.key")

    issuer_tls_enabled: bool = os.getenv("ISSUER_TLS_ENABLED", "true").lower() in ("1", "true", "yes")
    issuer_tls_cert: str = os.getenv("ISSUER_TLS_CERT", "/certs/issuer-simulator.crt")
    issuer_tls_key: str = os.getenv("ISSUER_TLS_KEY", "/certs/issuer-simulator.key")
    issuer_tls_ca: str = os.getenv("ISSUER_TLS_CA", "/certs/ca.crt")

    issuer_db_url: str = os.getenv("ISSUER_DB_URL", "")

    mini_siem_url: str = os.getenv("MINI_SIEM_URL", "http://mini-siem:8004")
    http_timeout_seconds: float = float(os.getenv("HTTP_CLIENT_TIMEOUT", "5.0"))


def get_settings() -> Settings:
    """Return a fresh Settings instance from current environment variables."""
    return Settings()
