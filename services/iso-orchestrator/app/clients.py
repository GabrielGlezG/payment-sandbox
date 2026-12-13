"""Async clients for token-vault-hsm (TLS), issuer-simulator (TCP 8583), and mini-siem."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
import ssl
import struct
from typing import Any, Optional

import httpx

from .config import Settings

logger = logging.getLogger("iso-orchestrator.clients")


class TokenVaultError(RuntimeError):
    """Raised when token-vault-hsm returns an error or invalid response."""


class IssuerTimeoutError(TimeoutError):
    """Raised when issuer-simulator times out on an ISO 8583 request."""


class IssuerConnectionError(RuntimeError):
    """Raised when issuer-simulator TCP connection fails."""


class TokenVaultClient:
    """HTTPS/TLS client for token-vault-hsm (detokenization & HSM MAC)."""

    def __init__(self, settings: Settings) -> None:
        self.base_url = settings.token_vault_url.rstrip("/")
        self.service_token = settings.token_vault_service_token
        self.service_name = settings.service_name
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=settings.token_vault_ca_bundle)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=settings.client_cert_file, keyfile=settings.client_key_file)
        self.verify: ssl.SSLContext = ctx

    def _headers(self) -> dict[str, str]:
        headers = {"X-Service-Name": self.service_name}
        if self.service_token:
            headers["Authorization"] = f"Bearer {self.service_token}"
            headers["X-Service-Token"] = self.service_token
        return headers

    async def detokenize(self, token: str) -> str:
        """Detokenize a payment token inside CDE. Never log the returned PAN."""
        async with httpx.AsyncClient(verify=self.verify, timeout=5.0) as client:
            resp = await client.post(
                f"{self.base_url}/detokenize",
                json={"token": token},
                headers=self._headers(),
            )
        if resp.status_code != 200:
            raise TokenVaultError(f"Detokenization failed with HTTP {resp.status_code}")
        pan = resp.json().get("pan")
        if not pan or not isinstance(pan, str):
            raise TokenVaultError("Token vault response missing PAN.")
        return pan

    async def sign_mac(self, payload: bytes) -> bytes:
        """Request HSM MAC signature (8 bytes) for ISO 8583 frame."""
        async with httpx.AsyncClient(verify=self.verify, timeout=5.0) as client:
            resp = await client.post(
                f"{self.base_url}/hsm/mac/sign",
                json={"payload_hex": payload.hex()},
                headers=self._headers(),
            )
        if resp.status_code != 200:
            raise TokenVaultError(f"HSM MAC sign failed with HTTP {resp.status_code}")
        data = resp.json()
        mac_hex = data.get("mac_hex") or data.get("mac")
        if not mac_hex or not isinstance(mac_hex, str):
            raise TokenVaultError("HSM MAC sign response missing mac_hex.")
        mac_bytes = bytes.fromhex(mac_hex)
        if len(mac_bytes) != 8:
            raise TokenVaultError(f"HSM MAC must be 8 bytes, got {len(mac_bytes)}.")
        return mac_bytes

    async def verify_mac(self, payload: bytes, mac: bytes) -> bool:
        """Verify HSM MAC signature on an incoming ISO 8583 response frame."""
        async with httpx.AsyncClient(verify=self.verify, timeout=5.0) as client:
            resp = await client.post(
                f"{self.base_url}/hsm/mac/verify",
                json={"payload_hex": payload.hex(), "mac": mac.hex(), "mac_hex": mac.hex()},
                headers=self._headers(),
            )
        if resp.status_code != 200:
            return False
        return bool(resp.json().get("valid", False))

    async def revoke_token(self, token: str, customer_id: Optional[str] = None) -> bool:
        """Revoke a multi_use token in token-vault-hsm over mTLS (keeps merchant-app out of CDE)."""
        payload: dict[str, Any] = {}
        if customer_id:
            payload["customer_id"] = customer_id
        async with httpx.AsyncClient(verify=self.verify, timeout=5.0) as client:
            resp = await client.post(
                f"{self.base_url}/tokens/{token}/revoke",
                json=payload,
                headers=self._headers(),
            )
        return resp.status_code == 200


class IssuerTcpClient:
    """Async binary TCP client for issuer-simulator:8583."""

    def __init__(self, settings: Settings) -> None:
        self.host = settings.issuer_host
        self.port = settings.issuer_port
        self.default_timeout = settings.issuer_timeout_seconds
        self.ssl_ctx: Optional[ssl.SSLContext] = None
        if settings.issuer_tls_enabled:
            ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=settings.token_vault_ca_bundle)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(certfile=settings.client_cert_file, keyfile=settings.client_key_file)
            self.ssl_ctx = ctx

    async def send_frame(self, iso_frame: bytes, timeout: Optional[float] = None) -> bytes:
        """Send 2-byte length-prefixed ISO 8583 frame over mTLS socket and await response within timeout."""
        effective_timeout = timeout if timeout is not None else self.default_timeout

        async def _exchange() -> bytes:
            reader, writer = await asyncio.open_connection(self.host, self.port, ssl=self.ssl_ctx)
            try:
                framed = struct.pack("!H", len(iso_frame)) + iso_frame
                writer.write(framed)
                await writer.drain()

                len_prefix = await reader.readexactly(2)
                (resp_len,) = struct.unpack("!H", len_prefix)
                return await reader.readexactly(resp_len)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        try:
            return await asyncio.wait_for(_exchange(), timeout=effective_timeout)
        except asyncio.TimeoutError as exc:
            raise IssuerTimeoutError(
                f"Timeout waiting for issuer-simulator ({effective_timeout}s)"
            ) from exc
        except OSError as exc:
            raise IssuerConnectionError(f"Failed to communicate with issuer-simulator: {exc}") from exc


class SiemClient:
    """Best-effort UTC audit event emitter to mini-siem (never sends PAN/CVV/PIN)."""

    def __init__(self, settings: Settings) -> None:
        self.base_url = settings.mini_siem_url.rstrip("/")
        self.service_name = settings.service_name

    async def emit_event(
        self,
        event_type: str,
        severity: str,
        uetr: str,
        details: dict[str, Any],
    ) -> None:
        payload = {
            "source_service": self.service_name,
            "event_type": event_type,
            "severity": severity,
            "message": f"{event_type} (uetr={uetr})",
            "payload": details,
            "correlation_id": uetr,
        }
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                await client.post(f"{self.base_url}/events", json=payload)
        except Exception as exc:  # pragma: no cover - best-effort telemetry
            logger.debug("mini-siem emit skipped/failed: %s", exc)
