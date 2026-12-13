"""Runtime configuration loaded from environment variables (zero hardcoded secrets)."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
from dataclasses import dataclass


def _bytes_from_hex_env(var_name: str, length: int) -> bytes:
    raw = os.getenv(var_name, "").strip()
    if raw:
        data = bytes.fromhex(raw)
        if len(data) != length:
            raise ValueError(f"{var_name} must be {length * 2} hex characters ({length} bytes)")
        return data
    return secrets.token_bytes(length)


def _hash_password(password: str, salt: bytes) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return f"{salt.hex()}:{digest.hex()}"


@dataclass(frozen=True)
class VaultConfig:
    kek_bytes: bytes
    token_hmac_key: bytes
    detokenize_service_token: str
    allowed_detokenize_caller: str
    admin_password_hash: str
    admin_totp_secret_b32: str
    vault_db_path: str
    siem_url: str

    @classmethod
    def from_env(cls) -> "VaultConfig":
        if os.getenv("VAULT_KEK_HEX", "").strip():
            kek_bytes = _bytes_from_hex_env("VAULT_KEK_HEX", 32)
        elif os.getenv("HSM_KEK_HEX", "").strip():
            hsm_raw = os.getenv("HSM_KEK_HEX", "").strip()
            try:
                kek_bytes = _bytes_from_hex_env("HSM_KEK_HEX", 32)
            except ValueError:
                kek_bytes = hashlib.sha256(hsm_raw.encode("utf-8")).digest()
        else:
            kek_bytes = secrets.token_bytes(32)
        if os.getenv("VAULT_TOKEN_HMAC_KEY_HEX", "").strip():
            token_hmac_key = _bytes_from_hex_env("VAULT_TOKEN_HMAC_KEY_HEX", 32)
        elif os.getenv("TOKEN_HMAC_SECRET", "").strip():
            token_hmac_key = hashlib.sha256(os.getenv("TOKEN_HMAC_SECRET", "").strip().encode("utf-8")).digest()
        else:
            token_hmac_key = secrets.token_bytes(32)

        detokenize_service_token = (
            os.getenv("VAULT_DETOKENIZE_SERVICE_TOKEN", "").strip()
            or os.getenv("ORCHESTRATOR_SERVICE_TOKEN", "").strip()
        )
        if not detokenize_service_token:
            detokenize_service_token = secrets.token_urlsafe(32)

        allowed_caller = os.getenv("VAULT_ALLOWED_DETOKENIZE_CALLER", "iso-orchestrator").strip()

        admin_password_hash = os.getenv("VAULT_ADMIN_PASSWORD_HASH", "").strip()
        if not admin_password_hash:
            raw_admin_pw = os.getenv("VAULT_ADMIN_PASSWORD", "").strip()
            if raw_admin_pw:
                if len(raw_admin_pw) < 12:
                    raise ValueError("VAULT_ADMIN_PASSWORD must be at least 12 characters")
                admin_password_hash = _hash_password(raw_admin_pw, secrets.token_bytes(16))
            else:
                ephemeral_pw = secrets.token_urlsafe(24)
                admin_password_hash = _hash_password(ephemeral_pw, secrets.token_bytes(16))

        admin_totp_secret_b32 = os.getenv("VAULT_ADMIN_TOTP_SECRET", "").strip()
        if not admin_totp_secret_b32:
            admin_totp_secret_b32 = base64.b32encode(secrets.token_bytes(20)).decode("ascii")

        vault_db_path = os.getenv("VAULT_DB_PATH", "/data/vault.db").strip() or "/data/vault.db"
        siem_url = (os.getenv("VAULT_SIEM_URL", "").strip() or os.getenv("MINI_SIEM_URL", "").strip())

        return cls(
            kek_bytes=kek_bytes,
            token_hmac_key=token_hmac_key,
            detokenize_service_token=detokenize_service_token,
            allowed_detokenize_caller=allowed_caller,
            admin_password_hash=admin_password_hash,
            admin_totp_secret_b32=admin_totp_secret_b32,
            vault_db_path=vault_db_path,
            siem_url=siem_url,
        )
