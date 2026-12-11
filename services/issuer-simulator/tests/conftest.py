"""Shared test fixtures (in-memory HMAC MAC client and capturing SIEM client)."""

from __future__ import annotations

import hashlib
import hmac
import sys
from pathlib import Path
from typing import Any

import pytest

# Ensure services/issuer-simulator is on sys.path for pytest invocations from any working directory
SERVICE_ROOT = Path(__file__).resolve().parent.parent
if str(SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVICE_ROOT))

from app.iso8583 import encode_frame  # noqa: E402
from app.state import SimulatorState  # noqa: E402


class FakeMacClient:
    """Deterministic in-memory HMAC-SHA256 MAC client for unit tests."""

    def __init__(self, key: bytes = b"test-only-ephemeral-mac-key-32b!") -> None:
        self._key = key

    async def sign(self, payload: bytes, mti: str) -> bytes:
        digest = hmac.new(self._key, payload, hashlib.sha256).digest()
        return digest[:8]

    async def verify(self, payload: bytes, mac: bytes, mti: str) -> bool:
        expected = await self.sign(payload, mti)
        return hmac.compare_digest(expected, mac)


class FakeSiemClient:
    """Captures emitted SIEM events in memory for assertions."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    async def emit(
        self,
        event_type: str,
        severity: str,
        message: str,
        pci_requirement: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.events.append(
            {
                "event_type": event_type,
                "severity": severity,
                "message": message,
                "pci_requirement": pci_requirement,
                "details": details or {},
            }
        )


def build_signed_frame(mti: str, fields: dict[int, str | bytes], mac_client: FakeMacClient) -> bytes:
    """Helper to build and synchronously sign an ISO 8583 frame in tests."""
    mac_de = 128 if (mti in ("0800", "0810", "0420", "0430") or any(de > 64 for de in fields)) else 64
    temp_fields = dict(fields)
    temp_fields[mac_de] = b"\x00" * 8
    raw = encode_frame(mti, temp_fields)
    mac_input = raw[:-8]
    mac = hmac.new(mac_client._key, mac_input, hashlib.sha256).digest()[:8]
    return mac_input + mac


@pytest.fixture
def sim_state() -> SimulatorState:
    return SimulatorState()


@pytest.fixture
def mac_client() -> FakeMacClient:
    return FakeMacClient()


@pytest.fixture
def siem_client() -> FakeSiemClient:
    return FakeSiemClient()
