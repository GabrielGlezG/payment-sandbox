"""FastAPI application for merchant-app (:8000, PCI DSS Out-of-Scope)."""

from __future__ import annotations

import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape

import httpx
from fastapi import FastAPI, HTTPException, Request

from .db import OrderDatabase
from .models import CheckoutRequest, OrderRecord, contains_prohibited_chd

logger = logging.getLogger("merchant-app")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

app = FastAPI(title="merchant-app", version="1.0.0")


def get_db() -> OrderDatabase:
    """Return configured OrderDatabase instance."""
    return OrderDatabase(os.getenv("MERCHANT_DB_PATH", "/data/merchant_orders.db"))


def _emit_siem_event(
    event_type: str,
    severity: str,
    message: str,
    payload: dict[str, Any] | None = None,
    correlation_id: str | None = None,
) -> None:
    """Best-effort emission of audit/security events to mini-siem."""
    siem_url = os.getenv("MINI_SIEM_URL", "http://mini-siem:8004").rstrip("/")
    try:
        with httpx.Client(timeout=2.0) as client:
            client.post(
                f"{siem_url}/events",
                json={
                    "source_service": "merchant-app",
                    "event_type": event_type,
                    "severity": severity,
                    "message": message,
                    "payload": payload or {},
                    "correlation_id": correlation_id,
                },
            )
    except httpx.HTTPError:
        logger.warning("No se pudo enviar evento '%s' a mini-siem", event_type)


def build_pacs008_xml(req: CheckoutRequest, order_id: str, uetr: str) -> str:
    """Build ISO 20022 pacs.008 XML with head.001 AppHdr using token only."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    msg_id = f"MSG-{order_id}"
    amount_str = f"{req.amount:.2f}"
    currency = escape(req.currency.upper())
    merchant_name = escape(req.merchant_name)
    town_name = escape(req.town_name)
    country = escape(req.country.upper())
    token = escape(req.token)

    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Envelope xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02">'
        "<AppHdr>"
        "<Fr><FIId><FinInstnId><BICFI>MERCHCLSCLRM</BICFI></FinInstnId></FIId></Fr>"
        "<To><FIId><FinInstnId><BICFI>ORCHCLRMXXX</BICFI></FinInstnId></FIId></To>"
        f"<BizMsgIdr>{msg_id}</BizMsgIdr>"
        "<MsgDefIdr>pacs.008.001.08</MsgDefIdr>"
        f"<CreDt>{now_iso}</CreDt>"
        "</AppHdr>"
        '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08">'
        "<FIToFICstmrCdtTrf>"
        "<GrpHdr>"
        f"<MsgId>{msg_id}</MsgId>"
        f"<CreDtTm>{now_iso}</CreDtTm>"
        "<NbOfTxs>1</NbOfTxs>"
        "<SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf>"
        "</GrpHdr>"
        "<CdtTrfTxInf>"
        "<PmtId>"
        f"<InstrId>{order_id}</InstrId>"
        f"<EndToEndId>{order_id}</EndToEndId>"
        f"<UETR>{uetr}</UETR>"
        "</PmtId>"
        f'<IntrBkSttlmAmt Ccy="{currency}">{amount_str}</IntrBkSttlmAmt>'
        "<Dbtr>"
        "<Nm>Tokenized Cardholder</Nm>"
        "<PstlAdr>"
        f"<TwnNm>{town_name}</TwnNm>"
        f"<Ctry>{country}</Ctry>"
        "</PstlAdr>"
        "</Dbtr>"
        "<DbtrAcct><Id><Othr>"
        f"<Id>{token}</Id>"
        "</Othr></Id></DbtrAcct>"
        "<Cdtr>"
        f"<Nm>{merchant_name}</Nm>"
        "<PstlAdr>"
        f"<TwnNm>{town_name}</TwnNm>"
        f"<Ctry>{country}</Ctry>"
        "</PstlAdr>"
        "</Cdtr>"
        "<RmtInf>"
        f"<Ustrd>TOKEN:{token}|LAST4:{req.last4}|EXP:{req.exp_month:02d}/{req.exp_year}</Ustrd>"
        "</RmtInf>"
        "</CdtTrfTxInf>"
        "</FIToFICstmrCdtTrf>"
        "</Document>"
        "</Envelope>"
    )


def _send_to_orchestrator(xml_payload: str) -> str:
    """Send token-only pacs.008 XML to iso-orchestrator over TLS and return order status."""
    orchestrator_url = os.getenv("ISO_ORCHESTRATOR_URL", "https://iso-orchestrator:8002").rstrip("/")
    ca_bundle = os.getenv("TLS_CA_BUNDLE")
    verify: bool | str = ca_bundle if ca_bundle else False

    try:
        with httpx.Client(timeout=10.0, verify=verify) as client:
            resp = client.post(
                f"{orchestrator_url}/iso20022/pacs008",
                content=xml_payload.encode("utf-8"),
                headers={"Content-Type": "application/xml"},
            )
    except httpx.HTTPError:
        return "ORCHESTRATOR_UNAVAILABLE"

    if resp.status_code in (200, 201, 202):
        body_upper = resp.text.upper()
        if "RJCT" in body_upper or "DECLINED" in body_upper:
            return "DECLINED"
        return "APPROVED"
    if resp.status_code == 422:
        return "VALIDATION_FAILED"
    return "FAILED"


@app.get("/health")
def health() -> dict[str, str]:
    """Healthcheck endpoint."""
    return {"status": "ok", "service": "merchant-app"}


@app.post("/checkout", response_model=OrderRecord, status_code=201)
async def checkout(request: Request) -> OrderRecord:
    """Process a token-only checkout without ever receiving, storing or logging PAN/CVV/PIN."""
    raw_body = await request.json()
    violation = contains_prohibited_chd(raw_body)
    if violation:
        _emit_siem_event(
            event_type="pci_boundary_violation",
            severity="CRITICAL",
            message=f"Rechazo en merchant-app por intento de envío de datos prohibidos ({violation}).",
            payload={"reason": violation},
        )
        raise HTTPException(
            status_code=400,
            detail=f"PCI Out-of-Scope violation: prohibited cardholder data ({violation}).",
        )

    req = CheckoutRequest(**raw_body)
    order_id = f"ord_{uuid.uuid4().hex[:12]}"
    uetr = str(uuid.uuid4())
    created_at_utc = datetime.now(timezone.utc).isoformat()

    pacs008_xml = build_pacs008_xml(req, order_id=order_id, uetr=uetr)
    status = _send_to_orchestrator(pacs008_xml)

    order = OrderRecord(
        order_id=order_id,
        token=req.token,
        last4=req.last4,
        exp_month=req.exp_month,
        exp_year=req.exp_year,
        amount=req.amount,
        currency=req.currency.upper(),
        uetr=uetr,
        status=status,
        created_at_utc=created_at_utc,
    )
    get_db().save_order(order)

    logger.info(
        "Orden procesada order_id=%s token=%s last4=%s status=%s uetr=%s",
        order.order_id,
        order.token,
        order.last4,
        order.status,
        order.uetr,
    )
    _emit_siem_event(
        event_type="order_checkout",
        severity="INFO" if status == "APPROVED" else "WARNING",
        message=f"Orden {order.order_id} en estado {order.status}",
        payload={"order_id": order.order_id, "last4": order.last4, "status": order.status},
        correlation_id=order.uetr,
    )
    return order


@app.get("/orders/{order_id}", response_model=OrderRecord)
def get_order(order_id: str) -> OrderRecord:
    """Retrieve a commercial order from local SQLite (token + last4 only)."""
    order = get_db().get_order(order_id)
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found")
    return order
