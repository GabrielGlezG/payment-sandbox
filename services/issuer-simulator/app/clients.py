"""Async clients for token-vault-hsm (MAC sign/verify) and mini-siem event ingestion."""

from __future__ import annotations

import logging
import ssl
from datetime import datetime, timezone
from typing import Any, Protocol

import httpx

from app.config import Settings

logger = logging.getLogger("issuer-simulator.clients")


class MacClientError(RuntimeError):
    """Raised when the HSM MAC service cannot be reached or returns an invalid response."""


class MacClient(Protocol):
    """Protocol for MAC signing and verification (injectable for tests)."""

    async def sign(self, payload: bytes, mti: str) -> bytes:
        """Compute an 8-byte MAC over payload."""
        ...

    async def verify(self, payload: bytes, mac: bytes, mti: str) -> bool:
        """Verify an 8-byte MAC over payload."""
        ...


class SiemClient(Protocol):
    """Protocol for emitting security/audit events to mini-siem."""

    async def emit(
        self,
        event_type: str,
        severity: str,
        message: str,
        pci_requirement: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Emit a structured UTC event to mini-siem."""
        ...


class HsmHttpMacClient:
    """HTTPS client for token-vault-hsm /hsm/mac/sign and /hsm/mac/verify endpoints."""

    def __init__(self, settings: Settings) -> None:
        self._base_url = settings.hsm_base_url.rstrip("/")
        self._timeout = settings.http_timeout_seconds
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=settings.hsm_ca_cert)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=settings.hsm_client_cert, keyfile=settings.hsm_client_key)
        self._ssl_ctx = ctx
        self._headers: dict[str, str] = {}
        if settings.hsm_service_token:
            self._headers["Authorization"] = f"Bearer {settings.hsm_service_token}"
            self._headers["X-Service-Token"] = settings.hsm_service_token

    async def sign(self, payload: bytes, mti: str) -> bytes:
        try:
            async with httpx.AsyncClient(verify=self._ssl_ctx, timeout=self._timeout) as client:
                resp = await client.post(
                    f"{self._base_url}/hsm/mac/sign",
                    json={"payload_hex": payload.hex().upper(), "mti": mti},
                    headers=self._headers,
                )
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            raise MacClientError(f"HSM MAC sign request failed: {exc}") from exc

        mac_hex = data.get("mac_hex") or data.get("mac")
        if not isinstance(mac_hex, str) or len(mac_hex) != 16:
            raise MacClientError("HSM MAC sign returned invalid MAC format.")
        return bytes.fromhex(mac_hex)

    async def verify(self, payload: bytes, mac: bytes, mti: str) -> bool:
        try:
            async with httpx.AsyncClient(verify=self._ssl_ctx, timeout=self._timeout) as client:
                resp = await client.post(
                    f"{self._base_url}/hsm/mac/verify",
                    json={
                        "payload_hex": payload.hex().upper(),
                        "mac": mac.hex().upper(),
                        "mac_hex": mac.hex().upper(),
                        "mti": mti,
                    },
                    headers=self._headers,
                )
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            raise MacClientError(f"HSM MAC verify request failed: {exc}") from exc

        return bool(data.get("valid", False))


class HttpSiemClient:
    """HTTP client for sending UTC append-only events to mini-siem."""

    def __init__(self, settings: Settings) -> None:
        self._base_url = settings.mini_siem_url.rstrip("/")
        self._timeout = settings.http_timeout_seconds

    async def emit(
        self,
        event_type: str,
        severity: str,
        message: str,
        pci_requirement: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        event_payload: dict[str, Any] = {
            "source_service": "issuer-simulator",
            "event_type": event_type,
            "severity": severity,
            "message": message,
            "payload": details or {},
        }
        if pci_requirement:
            event_payload["payload"]["pci_requirement"] = pci_requirement

        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(f"{self._base_url}/events", json=event_payload)
                resp.raise_for_status()
        except Exception as exc:
            logger.warning("Failed to deliver SIEM event %s: %s", event_type, exc)
