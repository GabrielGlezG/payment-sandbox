"""FastAPI application for iso-orchestrator (HTTPS/TLS :8002)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import os
import secrets
import threading
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response

from .clients import (
    IssuerConnectionError,
    IssuerTcpClient,
    IssuerTimeoutError,
    SiemClient,
    TokenVaultClient,
    TokenVaultError,
)
from .config import Settings, get_settings
from .iso20022 import (
    ISO20022ValidationError,
    ParsedISO20022Message,
    build_camt053_xml,
    build_camt054_xml,
    build_pacs002_xml,
    validate_and_parse_iso20022,
)
from .iso8583 import (
    ISO8583Error,
    build_0420_reversal,
    build_mac_input,
    pack_iso8583,
    translate_iso20022_to_0200,
    unpack_iso8583,
)
from .ledger import LedgerEntry, TransactionLedger

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)sZ %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("iso-orchestrator")

app = FastAPI(title="ISO 20022 / ISO 8583 Orchestrator", version="1.0.0")

_ledger = TransactionLedger(os.getenv("LEDGER_DB_PATH", "/data/orchestrator.db"))
_stan_lock = threading.Lock()
_stan_counter = 100000


def get_ledger() -> TransactionLedger:
    return _ledger


def get_token_vault(settings: Settings = Depends(get_settings)) -> TokenVaultClient:
    return TokenVaultClient(settings)


def get_issuer_client(settings: Settings = Depends(get_settings)) -> IssuerTcpClient:
    return IssuerTcpClient(settings)


def get_siem_client(settings: Settings = Depends(get_settings)) -> SiemClient:
    return SiemClient(settings)


def _next_stan() -> str:
    return _ledger.next_stan()


def _generate_rrn(stan: str) -> str:
    ts = datetime.now(timezone.utc).strftime("%y%j%H")
    suffix = f"{secrets.randbelow(10000):04d}"
    return f"{ts[:2]}{stan[:6]}{suffix}"[:12]


async def _extract_xml_bytes(request: Request) -> bytes:
    body = await request.body()
    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        try:
            data = json.loads(body.decode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid JSON wrapper: {exc}") from exc
        xml_str = data.get("xml") if isinstance(data, dict) else None
        if not xml_str or not isinstance(xml_str, str):
            raise HTTPException(status_code=422, detail="JSON body must contain 'xml' string.")
        return xml_str.encode("utf-8")
    return body


def _format_response(
    request: Request,
    *,
    pacs002_xml: str,
    camt054_xml: str,
    uetr: str,
    tx_status: str,
    de39: str,
    stan: str,
    rrn: str,
    truncations: list[dict[str, Any]],
    reversed_on_timeout: bool = False,
) -> Response:
    trunc_codes = ",".join(sorted({t["code"] for t in truncations}))
    headers = {
        "X-UETR": uetr,
        "X-STAN": stan,
        "X-RRN": rrn,
        "X-DE39": de39,
        "X-Tx-Status": tx_status,
        "X-Truncation-Codes": trunc_codes,
    }
    accept = (request.headers.get("accept") or "").lower()
    if "application/json" in accept:
        payload = {
            "uetr": uetr,
            "tx_status": tx_status,
            "de39": de39,
            "stan": stan,
            "rrn": rrn,
            "reversed_on_timeout": reversed_on_timeout,
            "truncations": truncations,
            "pacs002_xml": pacs002_xml,
            "camt054_xml": camt054_xml,
        }
        return Response(
            content=json.dumps(payload),
            media_type="application/json",
            headers=headers,
        )
    return Response(content=pacs002_xml, media_type="application/xml", headers=headers)


async def _process_payment_message(
    request: Request,
    expected_msg_type: str,
    settings: Settings,
    token_vault: TokenVaultClient,
    issuer_client: IssuerTcpClient,
    siem_client: SiemClient,
    ledger: TransactionLedger,
) -> Response:
    xml_bytes = await _extract_xml_bytes(request)
    try:
        parsed: ParsedISO20022Message = validate_and_parse_iso20022(
            xml_bytes,
            expected_msg_type=expected_msg_type,
            xsd_dir=settings.xsd_dir,
        )
    except ISO20022ValidationError as exc:
        logger.warning("ISO 20022 validation rejected (%s): %s", expected_msg_type, exc)
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    stan = _next_stan()
    rrn = _generate_rrn(stan)

    try:
        # PAN is held strictly in memory for DE 2 construction and NEVER logged.
        pan = await token_vault.detokenize(parsed.token)
    except TokenVaultError as exc:
        logger.error("TokenVault detokenize failed for UETR=%s: %s", parsed.uetr, exc)
        raise HTTPException(status_code=502, detail="Detokenization failure in CDE.") from exc

    fields_0200, truncations = translate_iso20022_to_0200(
        parsed,
        pan=pan,
        stan=stan,
        rrn=rrn,
        acquiring_id=settings.acquiring_institution_id,
        terminal_id=settings.terminal_id,
        merchant_id=settings.merchant_id,
    )
    del pan  # Drop reference promptly

    trunc_dicts = [t.to_dict() for t in truncations]
    if truncations:
        logger.warning(
            "Explicit field truncation recorded for UETR=%s: %s",
            parsed.uetr,
            [(t.code, t.source_field, t.target_de, t.original_length, t.truncated_length) for t in truncations],
        )
        await siem_client.emit_event(
            event_type="ISO20022_TRUNCATION",
            severity="INFO",
            uetr=parsed.uetr,
            details={"stan": stan, "rrn": rrn, "truncations": trunc_dicts},
        )

    mac_input_0200 = build_mac_input("0200", fields_0200, mac_de=64)
    try:
        fields_0200[64] = await token_vault.sign_mac(mac_input_0200)
    except TokenVaultError as exc:
        raise HTTPException(status_code=502, detail="HSM MAC signing failed.") from exc

    frame_0200 = pack_iso8583("0200", fields_0200)

    de39 = "96"
    tx_status = "RJCT"
    reason_text = ""
    reversed_on_timeout = False

    try:
        resp_bytes = await issuer_client.send_frame(frame_0200)
        resp_mti, resp_fields = unpack_iso8583(resp_bytes)
        if resp_mti != "0210" or 39 not in resp_fields:
            raise ISO8583Error(f"Unexpected issuer response MTI={resp_mti}")
        de39 = str(resp_fields[39])

        if 64 in resp_fields and isinstance(resp_fields[64], bytes):
            resp_mac_input = build_mac_input(resp_mti, resp_fields, mac_de=64)
            mac_ok = await token_vault.verify_mac(resp_mac_input, resp_fields[64])
            if not mac_ok:
                de39 = "96"
                reason_text = "Response MAC verification failed (DE 64)"
                await siem_client.emit_event(
                    event_type="MAC_VERIFICATION_FAILED",
                    severity="CRITICAL",
                    uetr=parsed.uetr,
                    details={"stan": stan, "rrn": rrn, "mti": resp_mti},
                )
        if de39 == "00":
            tx_status = "ACSC"
            reason_text = f"Approved by issuer (DE39=00 STAN={stan} RRN={rrn})"
        elif not reason_text:
            reason_text = f"Declined by issuer (DE39={de39} STAN={stan} RRN={rrn})"

    except IssuerTimeoutError:
        reversed_on_timeout = True
        logger.warning("Timeout on 0200 UETR=%s STAN=%s RRN=%s; triggering 0420 reversal", parsed.uetr, stan, rrn)
        fields_0420 = build_0420_reversal(fields_0200, original_mti="0200")
        mac_input_0420 = build_mac_input("0420", fields_0420, mac_de=128)
        try:
            fields_0420[128] = await token_vault.sign_mac(mac_input_0420)
            frame_0420 = pack_iso8583("0420", fields_0420)
            rev_resp_bytes = await issuer_client.send_frame(frame_0420)
            rev_mti, rev_fields = unpack_iso8583(rev_resp_bytes)
            de39 = str(rev_fields.get(39, "68"))
            if rev_mti != "0430":
                de39 = "68"
        except (IssuerTimeoutError, IssuerConnectionError, TokenVaultError, ISO8583Error) as rev_exc:
            logger.error("Reversal 0420 failed for UETR=%s: %s", parsed.uetr, rev_exc)
            de39 = "68"

        tx_status = "RJCT"
        reason_text = f"Timeout on 0200; automatic 0420 reversal DE39={de39} STAN={stan} RRN={rrn}"
        await siem_client.emit_event(
            event_type="ISO8583_TIMEOUT_REVERSAL",
            severity="HIGH",
            uetr=parsed.uetr,
            details={"stan": stan, "rrn": rrn, "de39": de39},
        )
    except (IssuerConnectionError, ISO8583Error) as exc:
        logger.error("Issuer communication/parse error UETR=%s: %s", parsed.uetr, exc)
        raise HTTPException(status_code=502, detail=f"Issuer communication error: {exc}") from exc

    pacs002_xml = build_pacs002_xml(
        uetr=parsed.uetr,
        msg_id=parsed.msg_id,
        end_to_end_id=parsed.end_to_end_id,
        tx_status=tx_status,
        de39=de39,
        stan=stan,
        rrn=rrn,
        reason_text=reason_text,
        truncations=truncations,
    )
    camt054_xml = build_camt054_xml(
        uetr=parsed.uetr,
        amount=parsed.amount,
        currency=parsed.currency,
        tx_status=tx_status,
        stan=stan,
        rrn=rrn,
        cdt_dbt_ind="DBIT",
    )

    ledger.record(
        LedgerEntry(
            uetr=parsed.uetr,
            msg_id=parsed.msg_id,
            end_to_end_id=parsed.end_to_end_id,
            amount=parsed.amount,
            currency=parsed.currency,
            tx_status=tx_status,
            de39=de39,
            stan=stan,
            rrn=rrn,
            cdt_dbt_ind="DBIT",
            truncations=trunc_dicts,
        )
    )

    return _format_response(
        request,
        pacs002_xml=pacs002_xml,
        camt054_xml=camt054_xml,
        uetr=parsed.uetr,
        tx_status=tx_status,
        de39=de39,
        stan=stan,
        rrn=rrn,
        truncations=trunc_dicts,
        reversed_on_timeout=reversed_on_timeout,
    )


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "iso-orchestrator"}


@app.post("/iso20022/pain001")
async def post_pain001(
    request: Request,
    settings: Settings = Depends(get_settings),
    token_vault: TokenVaultClient = Depends(get_token_vault),
    issuer_client: IssuerTcpClient = Depends(get_issuer_client),
    siem_client: SiemClient = Depends(get_siem_client),
    ledger: TransactionLedger = Depends(get_ledger),
) -> Response:
    return await _process_payment_message(
        request, "pain.001", settings, token_vault, issuer_client, siem_client, ledger
    )


@app.post("/iso20022/pacs008")
async def post_pacs008(
    request: Request,
    settings: Settings = Depends(get_settings),
    token_vault: TokenVaultClient = Depends(get_token_vault),
    issuer_client: IssuerTcpClient = Depends(get_issuer_client),
    siem_client: SiemClient = Depends(get_siem_client),
    ledger: TransactionLedger = Depends(get_ledger),
) -> Response:
    idem_key = (request.headers.get("Idempotency-Key") or "").strip()
    if idem_key:
        cached = ledger.get_idempotent(idem_key)
        if cached is not None:
            sc, ct, body = cached
            return Response(content=body, status_code=sc, media_type=ct, headers={"X-Idempotent-Replay": "true"})
    resp = await _process_payment_message(
        request, "pacs.008", settings, token_vault, issuer_client, siem_client, ledger
    )
    if idem_key and resp.status_code in (200, 201, 202):
        ledger.save_idempotent(idem_key, resp.status_code, resp.media_type or "application/xml", resp.body.decode("utf-8", errors="ignore"))
    return resp


@app.post("/tokens/revoke")
async def proxy_revoke_token(
    request: Request,
    token_vault: TokenVaultClient = Depends(get_token_vault),
) -> dict:
    """Out-of-Scope safe revocation proxy: forwards to token-vault-hsm:8444 over mTLS."""
    data = await request.json()
    token = str(data.get("token", "")).strip()
    customer_id = data.get("customer_id")
    if not token.startswith("tok_v1_"):
        raise HTTPException(status_code=422, detail="Invalid token format")
    ok = await token_vault.revoke_token(token, customer_id=customer_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Token not found or already revoked")
    return {"status": "revoked", "token": token}


@app.post("/iso20022/pacs004")
async def post_pacs004(
    request: Request,
    settings: Settings = Depends(get_settings),
    token_vault: TokenVaultClient = Depends(get_token_vault),
    issuer_client: IssuerTcpClient = Depends(get_issuer_client),
    siem_client: SiemClient = Depends(get_siem_client),
    ledger: TransactionLedger = Depends(get_ledger),
) -> Response:
    xml_bytes = await _extract_xml_bytes(request)
    try:
        parsed = validate_and_parse_iso20022(
            xml_bytes,
            expected_msg_type="pacs.004",
            xsd_dir=settings.xsd_dir,
        )
    except ISO20022ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    existing = ledger.get_by_uetr(parsed.uetr)
    stan = parsed.original_stan or (existing.stan if existing else _next_stan())
    rrn = parsed.original_rrn or (existing.rrn if existing else _generate_rrn(stan))

    try:
        pan = await token_vault.detokenize(parsed.token)
    except TokenVaultError as exc:
        raise HTTPException(status_code=502, detail="Detokenization failure in CDE.") from exc

    fields_0200, truncations = translate_iso20022_to_0200(
        parsed,
        pan=pan,
        stan=stan,
        rrn=rrn,
        acquiring_id=settings.acquiring_institution_id,
        terminal_id=settings.terminal_id,
        merchant_id=settings.merchant_id,
    )
    del pan

    fields_0420 = build_0420_reversal(fields_0200, original_mti="0200")
    mac_input_0420 = build_mac_input("0420", fields_0420, mac_de=128)
    try:
        fields_0420[128] = await token_vault.sign_mac(mac_input_0420)
        frame_0420 = pack_iso8583("0420", fields_0420)
        resp_bytes = await issuer_client.send_frame(frame_0420)
        resp_mti, resp_fields = unpack_iso8583(resp_bytes)
        if resp_mti != "0430" or 39 not in resp_fields:
            raise ISO8583Error(f"Unexpected reversal response MTI={resp_mti}")
        de39 = str(resp_fields[39])
    except (TokenVaultError, IssuerTimeoutError, IssuerConnectionError, ISO8583Error) as exc:
        raise HTTPException(status_code=502, detail=f"Return/reversal processing error: {exc}") from exc

    tx_status = "ACSC" if de39 == "00" else "RJCT"
    trunc_dicts = [t.to_dict() for t in truncations]

    pacs002_xml = build_pacs002_xml(
        uetr=parsed.uetr,
        msg_id=parsed.msg_id,
        end_to_end_id=parsed.end_to_end_id,
        tx_status=tx_status,
        de39=de39,
        stan=stan,
        rrn=rrn,
        reason_text=f"Payment return 0420/0430 DE39={de39} STAN={stan} RRN={rrn}",
        truncations=truncations,
    )
    camt054_xml = build_camt054_xml(
        uetr=parsed.uetr,
        amount=parsed.amount,
        currency=parsed.currency,
        tx_status=tx_status,
        stan=stan,
        rrn=rrn,
        cdt_dbt_ind="CRDT",
    )

    ledger.record(
        LedgerEntry(
            uetr=parsed.uetr,
            msg_id=parsed.msg_id,
            end_to_end_id=parsed.end_to_end_id,
            amount=parsed.amount,
            currency=parsed.currency,
            tx_status=tx_status,
            de39=de39,
            stan=stan,
            rrn=rrn,
            cdt_dbt_ind="CRDT",
            truncations=trunc_dicts,
        )
    )

    return _format_response(
        request,
        pacs002_xml=pacs002_xml,
        camt054_xml=camt054_xml,
        uetr=parsed.uetr,
        tx_status=tx_status,
        de39=de39,
        stan=stan,
        rrn=rrn,
        truncations=trunc_dicts,
    )


@app.get("/iso20022/camt053")
async def get_camt053(
    request: Request,
    ledger: TransactionLedger = Depends(get_ledger),
) -> Response:
    entries = ledger.list_entries()
    camt053_xml = build_camt053_xml(entries)
    accept = (request.headers.get("accept") or "").lower()
    if "application/json" in accept:
        return Response(
            content=json.dumps({"count": len(entries), "entries": entries, "camt053_xml": camt053_xml}),
            media_type="application/json",
        )
    return Response(content=camt053_xml, media_type="application/xml")
