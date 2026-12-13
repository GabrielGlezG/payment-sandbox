"""ISO 8583 transaction processor for 0800, 0200, and 0420 flows."""

from __future__ import annotations

import asyncio
import logging
import secrets
from datetime import datetime, timezone
from typing import Any

from app.clients import MacClient, MacClientError, SiemClient
from app.iso8583 import (
    ISO8583Error,
    ISO8583Message,
    decode_frame,
    encode_frame,
    extract_mac_parts,
    sanitize_fields_for_log,
)
from app.state import SimulatorState

logger = logging.getLogger("issuer-simulator.processor")

RESPONSE_MTI_MAP: dict[str, str] = {
    "0800": "0810",
    "0200": "0210",
    "0420": "0430",
}

ZERO_MAC = b"\x00" * 8


class IssuerProcessor:
    """Processes incoming ISO 8583 frames, verifies MACs, and builds signed responses."""

    def __init__(
        self,
        state: SimulatorState,
        mac_client: MacClient,
        siem_client: SiemClient,
        ledger: Any | None = None,
    ) -> None:
        self._state = state
        self._mac_client = mac_client
        self._siem_client = siem_client
        self._ledger = ledger

    async def process_frame(self, raw_frame: bytes) -> bytes:
        """Process a raw ISO 8583 request frame and return a raw ISO 8583 response frame."""
        msg: ISO8583Message | None = None
        mac_valid = False
        mac_error_reason: str | None = None

        try:
            msg, mac_input, mac_de, mac_bytes = extract_mac_parts(raw_frame)
        except ISO8583Error as exc:
            # Try decoding without MAC enforcement so we can still reply with DE 39 = "96"
            msg = decode_frame(raw_frame)
            mac_error_reason = str(exc)
            mac_input = b""
            mac_de = 128 if msg.has_secondary_bitmap else 64
            mac_bytes = b""

        if msg.mti not in RESPONSE_MTI_MAP:
            raise ISO8583Error(f"Unsupported request MTI: {msg.mti}")

        stan = str(msg.fields.get(11, ""))
        rrn = str(msg.fields.get(37, ""))
        safe_log_fields = sanitize_fields_for_log(msg.fields)
        logger.info("Received ISO 8583 MTI=%s fields=%s", msg.mti, safe_log_fields)

        if mac_error_reason is not None:
            await self._emit_mac_failure(
                event_type="MAC_MISSING_OR_MALFORMED",
                message=f"MAC missing or malformed on MTI {msg.mti}: {mac_error_reason}",
                mti=msg.mti,
                stan=stan,
                rrn=rrn,
                mac_de=mac_de,
            )
            return await self._build_and_sign_response(msg, response_code="96")

        if not self._state.mac_verifier_enabled:
            await self._emit_mac_failure(
                event_type="CONTROL_FAILURE_MAC_VERIFIER_DISABLED",
                message=f"MAC verifier is disabled; failing closed for MTI {msg.mti}.",
                mti=msg.mti,
                stan=stan,
                rrn=rrn,
                mac_de=mac_de,
            )
            return await self._build_and_sign_response(msg, response_code="96")

        try:
            mac_valid = await self._mac_client.verify(mac_input, mac_bytes, msg.mti)
        except MacClientError as exc:
            await self._emit_mac_failure(
                event_type="HSM_MAC_VERIFIER_UNREACHABLE",
                message=f"HSM MAC verification error for MTI {msg.mti}: {exc}",
                mti=msg.mti,
                stan=stan,
                rrn=rrn,
                mac_de=mac_de,
            )
            return await self._build_and_sign_response(msg, response_code="96")

        if not mac_valid:
            await self._emit_mac_failure(
                event_type="MAC_VERIFICATION_FAILED",
                message=f"MAC verification failed (DE {mac_de}) for MTI {msg.mti}.",
                mti=msg.mti,
                stan=stan,
                rrn=rrn,
                mac_de=mac_de,
            )
            return await self._build_and_sign_response(msg, response_code="96")

        # Apply configured artificial delay only to 0200 authorization requests (timeout simulation)
        if msg.mti == "0200" and self._state.delay_ms > 0:
            await asyncio.sleep(self._state.delay_ms / 1000.0)

        auth_id: str | None = None
        de48_raw = str(msg.fields.get(48, ""))
        uetr_val: str | None = None
        for part in de48_raw.split("|"):
            if part.startswith("UETR="):
                uetr_val = part.split("=", 1)[1].strip()
                break
        if msg.mti == "0200":
            raw_amt = str(msg.fields.get(4, "0"))
            amount_minor = int(raw_amt) if raw_amt.isdigit() else 0
            ccy_code = str(msg.fields.get(49, "840"))
            if self._ledger is not None:
                resp_code, auth_id = await self._ledger.authorize_0200(
                    stan=stan,
                    rrn=rrn,
                    pan_or_token=str(msg.fields.get(2, "")),
                    amount_minor=amount_minor,
                    currency_code=ccy_code,
                    mac_verified=True,
                    uetr=uetr_val,
                )
                return await self._build_and_sign_response(msg, response_code=resp_code, auth_id=auth_id)
            auth_id = f"{secrets.randbelow(900000) + 100000:06d}"
            self._state.authorized_transactions[(stan, rrn)] = {
                "amount": msg.fields.get(4, ""),
                "currency": msg.fields.get(49, ""),
                "auth_id": auth_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        elif msg.mti == "0420":
            raw_amt = str(msg.fields.get(4, "0"))
            amount_minor = int(raw_amt) if raw_amt.isdigit() else 0
            ccy_code = str(msg.fields.get(49, "840"))
            if self._ledger is not None:
                resp_code = await self._ledger.reverse_0420(
                    stan=stan,
                    rrn=rrn,
                    amount_minor=amount_minor,
                    currency_code=ccy_code,
                    mac_verified=True,
                    uetr=uetr_val,
                )
                return await self._build_and_sign_response(msg, response_code=resp_code)
            self._state.reversed_transactions.add((stan, rrn))

        return await self._build_and_sign_response(msg, response_code="00", auth_id=auth_id)

    async def _emit_mac_failure(
        self,
        event_type: str,
        message: str,
        mti: str,
        stan: str,
        rrn: str,
        mac_de: int,
    ) -> None:
        await self._siem_client.emit(
            event_type=event_type,
            severity="CRITICAL",
            message=message,
            pci_requirement="10.7.2",
            details={
                "mti": mti,
                "stan": stan,
                "rrn": rrn,
                "mac_de": mac_de,
                "response_code": "96",
            },
        )

    async def _build_and_sign_response(
        self,
        req: ISO8583Message,
        response_code: str,
        auth_id: str | None = None,
    ) -> bytes:
        resp_mti = RESPONSE_MTI_MAP[req.mti]
        resp_fields: dict[int, str | bytes] = {}

        if req.mti == "0800":
            for de in (7, 11, 70):
                if de in req.fields:
                    resp_fields[de] = req.fields[de]
            resp_fields[39] = response_code
            mac_de = 128
        elif req.mti == "0200":
            # Echo non-sensitive transaction fields; never echo Track 2 (35) or PIN (52)
            for de in (2, 3, 4, 7, 11, 12, 13, 32, 37, 41, 42, 49):
                if de in req.fields:
                    resp_fields[de] = req.fields[de]
            if response_code == "00" and auth_id:
                resp_fields[38] = auth_id
            resp_fields[39] = response_code
            mac_de = 64
        else:  # 0420 -> 0430
            for de in (2, 3, 4, 7, 11, 12, 13, 32, 37, 41, 42, 49, 90):
                if de in req.fields:
                    resp_fields[de] = req.fields[de]
            resp_fields[39] = response_code
            mac_de = 128

        resp_fields[mac_de] = ZERO_MAC
        unsigned_frame = encode_frame(resp_mti, resp_fields)
        mac_input = unsigned_frame[:-8]

        try:
            mac = await self._mac_client.sign(mac_input, resp_mti)
            if len(mac) != 8:
                mac = ZERO_MAC
        except MacClientError:
            mac = ZERO_MAC

        logger.info(
            "Sending ISO 8583 MTI=%s DE39=%s fields=%s",
            resp_mti,
            response_code,
            sanitize_fields_for_log(resp_fields),
        )
        return mac_input + mac
