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
from .models import (
    CheckoutRequest,
    OrderRecord,
    SavedPaymentMethodIn,
    SavedPaymentMethodRecord,
    contains_prohibited_chd,
)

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
    ca_bundle = os.getenv("TLS_CA_BUNDLE", "/certs/ca.crt")
    verify: str = ca_bundle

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


@app.post("/customers/{customer_id}/payment-methods", response_model=SavedPaymentMethodRecord, status_code=201)
async def save_customer_payment_method(customer_id: str, request: Request) -> SavedPaymentMethodRecord:
    """Save non-sensitive card-on-file metadata (token_id + brand + last4 + expiry)."""
    raw_body = await request.json()
    violation = contains_prohibited_chd(raw_body)
    if violation:
        _emit_siem_event(
            event_type="pci_boundary_violation",
            severity="CRITICAL",
            message=f"Rechazo en merchant-app al guardar tarjeta por datos prohibidos ({violation}).",
            payload={"reason": violation, "customer_id": customer_id},
        )
        raise HTTPException(
            status_code=400,
            detail=f"PCI Out-of-Scope violation: prohibited cardholder data ({violation}).",
        )
    data = SavedPaymentMethodIn(**raw_body)
    record = SavedPaymentMethodRecord(
        customer_id=customer_id,
        token_id=data.token_id,
        brand=data.brand.upper(),
        last4=data.last4,
        exp_month=data.exp_month,
        exp_year=data.exp_year,
        created_at_utc=datetime.now(timezone.utc).isoformat(),
    )
    return get_db().save_payment_method(record)


@app.get("/customers/{customer_id}/payment-methods", response_model=list[SavedPaymentMethodRecord])
def list_customer_payment_methods(customer_id: str) -> list[SavedPaymentMethodRecord]:
    """List saved payment methods for the specified customer_id."""
    return get_db().list_payment_methods(customer_id)


@app.delete("/customers/{customer_id}/payment-methods/{token_id}")
def delete_customer_payment_method(customer_id: str, token_id: str) -> dict[str, object]:
    """Delete a saved payment method and revoke multi_use token in vault via iso-orchestrator."""
    deleted = get_db().delete_payment_method(customer_id, token_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Saved payment method not found")
    orchestrator_url = os.getenv("ISO_ORCHESTRATOR_URL", "https://iso-orchestrator:8002").rstrip("/")
    ca_bundle = os.getenv("TLS_CA_BUNDLE", "/certs/ca.crt")
    revoked_in_vault = False
    try:
        with httpx.Client(timeout=4.0, verify=ca_bundle) as client:
            r = client.post(
                f"{orchestrator_url}/tokens/revoke",
                json={"token": token_id, "customer_id": customer_id},
            )
            revoked_in_vault = r.status_code == 200
    except httpx.HTTPError:
        logger.warning("No se pudo revocar %s en token-vault-hsm vía iso-orchestrator", token_id)
    return {"status": "deleted", "customer_id": customer_id, "token_id": token_id, "revoked_in_vault": revoked_in_vault}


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
    db = get_db()

    idem_key = (request.headers.get("Idempotency-Key") or "").strip() or None
    if idem_key:
        existing_order = db.get_order_by_idempotency_key(idem_key)
        if existing_order is not None:
            return existing_order

    # Mitigate abuse of high-value multi_use tokens across customers
    existing_owners = db.get_token_owners(req.token)
    if existing_owners and (not req.customer_id or req.customer_id not in existing_owners):
        _emit_siem_event(
            event_type="token_ownership_violation",
            severity="CRITICAL",
            message=f"Intento de uso de token guardado perteneciente a otro cliente (caller={req.customer_id}).",
            payload={"token_last4": req.last4, "caller_customer_id": req.customer_id},
        )
        raise HTTPException(
            status_code=403,
            detail="Saved payment method does not belong to this customer.",
        )

    effective_token_type = "multi_use" if (req.save_card or req.token_type == "multi_use" or existing_owners) else "single_use"
    if req.save_card and req.customer_id:
        db.save_payment_method(
            SavedPaymentMethodRecord(
                customer_id=req.customer_id,
                token_id=req.token,
                brand=req.brand.upper(),
                last4=req.last4,
                exp_month=req.exp_month,
                exp_year=req.exp_year,
                created_at_utc=datetime.now(timezone.utc).isoformat(),
            )
        )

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
        customer_id=req.customer_id,
        token_type=effective_token_type,
        created_at_utc=created_at_utc,
    )
    db.save_order(order, idempotency_key=idem_key)

    logger.info(
        "Orden procesada order_id=%s token=%s token_type=%s last4=%s status=%s uetr=%s",
        order.order_id,
        order.token,
        order.token_type,
        order.last4,
        order.status,
        order.uetr,
    )
    _emit_siem_event(
        event_type="order_checkout",
        severity="INFO" if status == "APPROVED" else "WARNING",
        message=f"Orden {order.order_id} ({order.token_type}) en estado {order.status}",
        payload={
            "order_id": order.order_id,
            "last4": order.last4,
            "status": order.status,
            "token_type": order.token_type,
            "customer_id": order.customer_id,
        },
        correlation_id=order.uetr,
    )
    return order


@app.get("/orders", response_model=list[OrderRecord])
def list_orders(limit: int = 100) -> list[OrderRecord]:
    """List real persisted commercial orders (token + last4 only, zero PAN/CVV)."""
    return get_db().list_orders(limit=min(max(limit, 1), 500))


def _build_pacs004_xml(order: OrderRecord) -> str:
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    msg_id = f"RTR-{order.order_id}"
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Envelope xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02">'
        "<AppHdr>"
        "<Fr><FIId><FinInstnId><BICFI>MERCHCLSCLRM</BICFI></FinInstnId></FIId></Fr>"
        "<To><FIId><FinInstnId><BICFI>ORCHCLRMXXX</BICFI></FinInstnId></FIId></To>"
        f"<BizMsgIdr>{msg_id}</BizMsgIdr>"
        "<MsgDefIdr>pacs.004.001.09</MsgDefIdr>"
        f"<CreDt>{now_iso}</CreDt>"
        "</AppHdr>"
        '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.004.001.09">'
        "<PmtRtr>"
        f"<GrpHdr><MsgId>{msg_id}</MsgId><CreDtTm>{now_iso}</CreDtTm><NbOfTxs>1</NbOfTxs></GrpHdr>"
        "<TxInf>"
        f"<RtrId>{msg_id}</RtrId>"
        f"<OrgnlEndToEndId>{order.order_id}</OrgnlEndToEndId>"
        f"<OrgnlUETR>{order.uetr}</OrgnlUETR>"
        f"<UETR>{order.uetr}</UETR>"
        f'<RtrdIntrBkSttlmAmt Ccy="{escape(order.currency)}">{order.amount:.2f}</RtrdIntrBkSttlmAmt>'
        f"<Dbtr><Nm>Comercio</Nm><PstlAdr><TwnNm>Santiago</TwnNm><Ctry>CL</Ctry></PstlAdr></Dbtr>"
        f"<DbtrAcct><Id><Othr><Id>{escape(order.token)}</Id></Othr></Id></DbtrAcct>"
        "</TxInf>"
        "</PmtRtr>"
        "</Document>"
        "</Envelope>"
    )


@app.post("/orders/{order_id}/refund", response_model=OrderRecord)
def refund_order(order_id: str) -> OrderRecord:
    """Issue a pacs.004 payment return through iso-orchestrator and mark order REFUNDED."""
    db = get_db()
    order = db.get_order(order_id)
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found")
    if order.status != "APPROVED":
        raise HTTPException(status_code=409, detail=f"Only APPROVED orders can be refunded (current: {order.status})")

    orchestrator_url = os.getenv("ISO_ORCHESTRATOR_URL", "https://iso-orchestrator:8002").rstrip("/")
    ca_bundle = os.getenv("TLS_CA_BUNDLE", "/certs/ca.crt")
    pacs004_xml = _build_pacs004_xml(order)
    try:
        with httpx.Client(timeout=10.0, verify=ca_bundle) as client:
            resp = client.post(
                f"{orchestrator_url}/iso20022/pacs004",
                content=pacs004_xml.encode("utf-8"),
                headers={"Content-Type": "application/xml"},
            )
        if resp.status_code not in (200, 201, 202):
            raise HTTPException(status_code=502, detail=f"Refund rejected by orchestrator (HTTP {resp.status_code})")
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail="Orchestrator unavailable for refund") from exc

    updated = db.update_order_status(order_id, "REFUNDED")
    _emit_siem_event(
        event_type="order_refund",
        severity="INFO",
        message=f"Reembolso pacs.004 completado para orden {order_id}",
        payload={"order_id": order_id, "last4": order.last4, "amount": order.amount, "currency": order.currency},
        correlation_id=order.uetr,
    )
    return updated or order


@app.get("/orders/{order_id}", response_model=OrderRecord)
def get_order(order_id: str) -> OrderRecord:
    """Retrieve a commercial order from local SQLite (token + last4 only)."""
    order = get_db().get_order(order_id)
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found")
    return order
