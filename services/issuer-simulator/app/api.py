"""FastAPI HTTP control API (:8003) and lifespan orchestration for TCP switch (:8583)."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from pydantic import BaseModel, Field

from app.clients import HsmHttpMacClient, HttpSiemClient, MacClient, SiemClient
from app.config import Settings, get_settings
from app.processor import IssuerProcessor
from app.state import SimulatorState
from app.tcp_server import ISO8583TCPServer


class DelayControlRequest(BaseModel):
    """Request body for POST /control/delay."""

    delay_ms: int = Field(..., ge=0, le=120_000, description="Artificial delay in milliseconds for 0200")


class MacVerifierControlRequest(BaseModel):
    """Request body for POST /control/mac-verifier."""

    enabled: bool = Field(..., description="Enable or disable mandatory MAC verification")


def create_app(
    settings: Settings | None = None,
    state: SimulatorState | None = None,
    mac_client: MacClient | None = None,
    siem_client: SiemClient | None = None,
    start_tcp: bool = True,
) -> FastAPI:
    """Create the FastAPI control application with injectable dependencies."""
    cfg = settings or get_settings()
    sim_state = state or SimulatorState()
    mac = mac_client or HsmHttpMacClient(cfg)
    siem = siem_client or HttpSiemClient(cfg)
    processor = IssuerProcessor(state=sim_state, mac_client=mac, siem_client=siem)
    tcp_server = ISO8583TCPServer(processor=processor, host=cfg.tcp_host, port=cfg.tcp_port)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if start_tcp:
            await tcp_server.start()
        try:
            yield
        finally:
            if start_tcp:
                await tcp_server.stop()

    app = FastAPI(
        title="Issuer Simulator Control API",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.sim_state = sim_state
    app.state.tcp_server = tcp_server
    app.state.processor = processor
    app.state.siem_client = siem

    @app.get("/health")
    async def health() -> dict[str, object]:
        return {
            "status": "ok",
            "delay_ms": sim_state.delay_ms,
            "mac_verifier_enabled": sim_state.mac_verifier_enabled,
        }

    @app.get("/control/status")
    async def control_status() -> dict[str, object]:
        return {
            "delay_ms": sim_state.delay_ms,
            "mac_verifier_enabled": sim_state.mac_verifier_enabled,
            "authorized_count": len(sim_state.authorized_transactions),
            "reversed_count": len(sim_state.reversed_transactions),
        }

    @app.post("/control/delay")
    async def set_delay(body: DelayControlRequest) -> dict[str, object]:
        sim_state.delay_ms = body.delay_ms
        await siem.emit(
            event_type="CONTROL_DELAY_UPDATED",
            severity="INFO",
            message=f"Artificial 0200 delay set to {body.delay_ms} ms.",
            details={"delay_ms": body.delay_ms},
        )
        return {"status": "ok", "delay_ms": sim_state.delay_ms}

    @app.post("/control/mac-verifier")
    async def set_mac_verifier(body: MacVerifierControlRequest) -> dict[str, object]:
        sim_state.mac_verifier_enabled = body.enabled
        if not body.enabled:
            await siem.emit(
                event_type="CONTROL_FAILURE_MAC_VERIFIER_DISABLED",
                severity="CRITICAL",
                message="Critical security control failure: MAC verifier disabled on issuer-simulator.",
                pci_requirement="10.7.2",
                details={"mac_verifier_enabled": False},
            )
        else:
            await siem.emit(
                event_type="CONTROL_MAC_VERIFIER_RESTORED",
                severity="INFO",
                message="MAC verifier re-enabled on issuer-simulator.",
                pci_requirement="10.7.2",
                details={"mac_verifier_enabled": True},
            )
        return {"status": "ok", "mac_verifier_enabled": sim_state.mac_verifier_enabled}

    return app
