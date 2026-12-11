"""Integration tests for TCP switch (:8583) and HTTP control API (:8003)."""

from __future__ import annotations

import asyncio
import struct
import time

from fastapi.testclient import TestClient

from app.api import create_app
from app.config import Settings
from app.iso8583 import decode_frame
from app.processor import IssuerProcessor
from app.state import SimulatorState
from app.tcp_server import ISO8583TCPServer
from tests.conftest import FakeMacClient, FakeSiemClient, build_signed_frame


def test_tcp_server_length_prefixed_and_delay(
    sim_state: SimulatorState,
    mac_client: FakeMacClient,
    siem_client: FakeSiemClient,
) -> None:
    async def scenario() -> None:
        processor = IssuerProcessor(sim_state, mac_client, siem_client)
        server = ISO8583TCPServer(processor=processor, host="127.0.0.1", port=0)
        await server.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", server.bound_port)

            # 1) 0800 echo
            req_0800 = build_signed_frame("0800", {7: "1211151500", 11: "000010", 70: "301"}, mac_client)
            writer.write(struct.pack("!H", len(req_0800)) + req_0800)
            await writer.drain()

            (resp_len,) = struct.unpack("!H", await reader.readexactly(2))
            resp_0810 = decode_frame(await reader.readexactly(resp_len))
            assert resp_0810.mti == "0810"
            assert resp_0810.fields[39] == "00"

            # 2) Configure 150ms delay and verify 0200 is delayed
            sim_state.delay_ms = 150
            req_0200 = build_signed_frame(
                "0200",
                {
                    2: "4111111111111111",
                    3: "000000",
                    4: "000000005000",
                    7: "1211151505",
                    11: "000011",
                    37: "634515000011",
                    49: "152",
                },
                mac_client,
            )
            t0 = time.monotonic()
            writer.write(struct.pack("!H", len(req_0200)) + req_0200)
            await writer.drain()
            (resp_len2,) = struct.unpack("!H", await reader.readexactly(2))
            resp_0210 = decode_frame(await reader.readexactly(resp_len2))
            elapsed_ms = (time.monotonic() - t0) * 1000.0

            assert resp_0210.mti == "0210"
            assert resp_0210.fields[39] == "00"
            assert elapsed_ms >= 130.0

            writer.close()
            await writer.wait_closed()
        finally:
            await server.stop()

    asyncio.run(scenario())


def test_http_control_api_delay_and_mac_verifier(
    sim_state: SimulatorState,
    mac_client: FakeMacClient,
    siem_client: FakeSiemClient,
) -> None:
    app = create_app(
        settings=Settings(),
        state=sim_state,
        mac_client=mac_client,
        siem_client=siem_client,
        start_tcp=False,
    )
    with TestClient(app) as client:
        r = client.get("/health")
        assert r.status_code == 200
        assert r.json()["mac_verifier_enabled"] is True

        r_delay = client.post("/control/delay", json={"delay_ms": 2500})
        assert r_delay.status_code == 200
        assert sim_state.delay_ms == 2500

        r_mac_off = client.post("/control/mac-verifier", json={"enabled": False})
        assert r_mac_off.status_code == 200
        assert sim_state.mac_verifier_enabled is False
        assert any(
            e["event_type"] == "CONTROL_FAILURE_MAC_VERIFIER_DISABLED"
            and e["severity"] == "CRITICAL"
            and e["pci_requirement"] == "10.7.2"
            for e in siem_client.events
        )

        r_mac_on = client.post("/control/mac-verifier", json={"enabled": True})
        assert r_mac_on.status_code == 200
        assert sim_state.mac_verifier_enabled is True
