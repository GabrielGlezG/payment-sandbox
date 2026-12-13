"""Configuration loaded from environment variables (no hardcoded secrets)."""

from functools import lru_cache
from pathlib import Path
import os
from pydantic import BaseModel


def _default_xsd_dir() -> str:
    """Resolve default XSD directory in container or repo workspace."""
    candidates = [Path("/app/resources")]
    for parent in Path(__file__).resolve().parents:
        candidates.append(parent / ".agents" / "skills" / "iso20022-xsd-validator" / "resources")
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return str(candidates[0])


class Settings(BaseModel):
    """Runtime settings for iso-orchestrator."""

    service_name: str = "iso-orchestrator"
    host: str = os.getenv("ISO_ORCHESTRATOR_HOST", "0.0.0.0")
    port: int = int(os.getenv("ISO_ORCHESTRATOR_PORT", "8002"))

    token_vault_url: str = os.getenv("TOKEN_VAULT_URL", "https://token-vault-hsm:8444")
    token_vault_service_token: str = os.getenv(
        "TOKEN_VAULT_SERVICE_TOKEN",
        os.getenv("ISO_ORCHESTRATOR_SERVICE_TOKEN", os.getenv("ORCHESTRATOR_SERVICE_TOKEN", "")),
    )
    token_vault_ca_bundle: str = os.getenv("TOKEN_VAULT_CA_BUNDLE", "/certs/ca.crt")
    client_cert_file: str = os.getenv("CLIENT_CERT_FILE", "/certs/iso-orchestrator.crt")
    client_key_file: str = os.getenv("CLIENT_KEY_FILE", "/certs/iso-orchestrator.key")

    issuer_host: str = os.getenv("ISSUER_HOST", os.getenv("ISSUER_TCP_HOST", "issuer-simulator"))
    issuer_port: int = int(os.getenv("ISSUER_PORT", os.getenv("ISSUER_TCP_PORT", "8583")))
    issuer_timeout_seconds: float = float(os.getenv("ISSUER_TIMEOUT_SECONDS", "3.0"))
    issuer_tls_enabled: bool = os.getenv("ISSUER_TLS_ENABLED", "true").lower() in {
        "1",
        "true",
        "yes",
    }
    require_xsd: bool = os.getenv("REQUIRE_XSD", "true").lower() in {"1", "true", "yes"}

    mini_siem_url: str = os.getenv("MINI_SIEM_URL", "http://mini-siem:8004")

    acquiring_institution_id: str = os.getenv("ACQUIRING_INSTITUTION_ID", "000001")
    terminal_id: str = os.getenv("TERMINAL_ID", "TERM0001")
    merchant_id: str = os.getenv("MERCHANT_ID", "MERCHANT0000001")

    xsd_dir: str = os.getenv("ISO20022_XSD_DIR", _default_xsd_dir())
    ledger_db_path: str = os.getenv("LEDGER_DB_PATH", ":memory:")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
