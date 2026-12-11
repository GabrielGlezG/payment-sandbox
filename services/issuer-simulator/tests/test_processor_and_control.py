"""Unit tests for IssuerProcessor (0800, 0200, 0420, MAC failure, control failure, log safety)."""

from __future__ import annotations

import asyncio
import logging

from app.iso8583 import decode_frame, extract_mac_parts
from app.processor import IssuerProcessor
from app.state import SimulatorState
from tests.conftest import FakeMacClient, FakeSiemClient, build_signed_frame


def test_0800_signon_and_echo_flow(
    sim_state: SimulatorState,
    mac_client: FakeMacClient,
    siem_client: FakeSiemClient,
) -> None:
    processor = IssuerProcessor(sim_state, mac_client, siem_client)
    req_raw = build_signed_frame(
        "0800",
        {7: "1211151500", 11: "000001", 70: "001"},
        mac_client,
    )
    resp_raw = asyncio.run(processor.process_frame(req_raw))
    msg, mac_input, mac_de, mac_bytes = extract_mac_parts(resp_raw)

    assert msg.mti == "0810"
    assert msg.has_secondary_bitmap
    assert mac_de == 128
    assert msg.fields[39] == "00"
    assert msg.fields[70] == "001"
    assert asyncio.run(mac_client.verify(mac_input, mac_bytes, "0810"))


def test_0200_approved_and_0420_reversal_preserves_stan_rrn(
    sim_state: SimulatorState,
    mac_client: FakeMacClient,
    siem_client: FakeSiemClient,
    caplog,
) -> None:
    processor = IssuerProcessor(sim_state, mac_client, siem_client)
    pan = "4532019988776655"
    track2 = "4532019988776655=291210100000"
    pin_block = b"\x04\x12\x34\xff\xff\xff\xff\xff"

    req_0200 = build_signed_frame(
        "0200",
        {
            2: pan,
            3: "000000",
            4: "000000025000",
            7: "1211152000",
            11: "000777",
            12: "152000",
            13: "1211",
            22: "012",
            25: "59",
            32: "100001",
            35: track2,
            37: "634515000777",
            41: "TERM0001",
            42: "MERCH0000000001",
            49: "152",
            52: pin_block,
        },
        mac_client,
    )

    with caplog.at_level(logging.INFO):
        resp_0210_raw = asyncio.run(processor.process_frame(req_0200))

    # Ensure sensitive cardholder data was never logged
    assert pan not in caplog.text
    assert track2 not in caplog.text
    assert pin_block.hex() not in caplog.text

    msg_0210, mac_in_0210, mac_de_0210, mac_0210 = extract_mac_parts(resp_0210_raw)
    assert msg_0210.mti == "0210"
    assert mac_de_0210 == 64
    assert msg_0210.fields[39] == "00"
    assert 38 in msg_0210.fields
    assert 35 not in msg_0210.fields
    assert 52 not in msg_0210.fields
    assert asyncio.run(mac_client.verify(mac_in_0210, mac_0210, "0210"))
    assert ("000777", "634515000777") in sim_state.authorized_transactions

    # Now send 0420 reversal preserving STAN (DE 11) and RRN (DE 37)
    req_0420 = build_signed_frame(
        "0420",
        {
            2: pan,
            3: "000000",
            4: "000000025000",
            7: "1211152005",
            11: "000777",
            37: "634515000777",
            90: "020000077712111520000000010000100000000000",
        },
        mac_client,
    )
    resp_0430_raw = asyncio.run(processor.process_frame(req_0420))
    msg_0430, mac_in_0430, mac_de_0430, mac_0430 = extract_mac_parts(resp_0430_raw)

    assert msg_0430.mti == "0430"
    assert msg_0430.has_secondary_bitmap
    assert mac_de_0430 == 128
    assert msg_0430.fields[11] == "000777"
    assert msg_0430.fields[37] == "634515000777"
    assert msg_0430.fields[39] == "00"
    assert asyncio.run(mac_client.verify(mac_in_0430, mac_0430, "0430"))
    assert ("000777", "634515000777") in sim_state.reversed_transactions


def test_tampered_amount_fails_mac_returns_96_and_emits_siem_alert(
    sim_state: SimulatorState,
    mac_client: FakeMacClient,
    siem_client: FakeSiemClient,
) -> None:
    processor = IssuerProcessor(sim_state, mac_client, siem_client)
    valid_raw = build_signed_frame(
        "0200",
        {
            2: "4111111111111111",
            3: "000000",
            4: "000000010000",
            7: "1211151500",
            11: "000999",
            37: "634515000999",
            49: "152",
        },
        mac_client,
    )
    # Tamper 1 digit in DE 4 (amount) without updating MAC
    tampered_raw = valid_raw.replace(b"000000010000", b"000000090000", 1)
    assert tampered_raw != valid_raw

    resp_raw = asyncio.run(processor.process_frame(tampered_raw))
    resp_msg = decode_frame(resp_raw)
    assert resp_msg.mti == "0210"
    assert resp_msg.fields[39] == "96"
    assert len(siem_client.events) == 1
    assert siem_client.events[0]["event_type"] == "MAC_VERIFICATION_FAILED"
    assert siem_client.events[0]["severity"] == "CRITICAL"
    assert siem_client.events[0]["pci_requirement"] == "10.7.2"


def test_disabled_mac_verifier_fails_closed_with_96_and_alerts_siem(
    sim_state: SimulatorState,
    mac_client: FakeMacClient,
    siem_client: FakeSiemClient,
) -> None:
    sim_state.mac_verifier_enabled = False
    processor = IssuerProcessor(sim_state, mac_client, siem_client)
    req_raw = build_signed_frame(
        "0200",
        {
            2: "4111111111111111",
            3: "000000",
            4: "000000010000",
            7: "1211151500",
            11: "000888",
            37: "634515000888",
            49: "152",
        },
        mac_client,
    )
    resp_raw = asyncio.run(processor.process_frame(req_raw))
    resp_msg = decode_frame(resp_raw)
    assert resp_msg.fields[39] == "96"
    assert siem_client.events[0]["event_type"] == "CONTROL_FAILURE_MAC_VERIFIER_DISABLED"
    assert siem_client.events[0]["pci_requirement"] == "10.7.2"
