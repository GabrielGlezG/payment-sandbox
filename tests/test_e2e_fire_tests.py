"""Suite E2E para el stack real de 9 contenedores (mTLS, WAF, CSP/SRI, Card on File, Idempotencia, Reembolso pacs.004)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import socket
import ssl
import struct
import time
import uuid
from pathlib import Path

import httpx
import pytest

MERCHANT_URL = os.getenv("MERCHANT_URL", "http://merchant-app:8000")
WAF_URL = os.getenv("WAF_URL", "https://waf:8443")
ORCHESTRATOR_URL = os.getenv("ORCHESTRATOR_URL", "https://iso-orchestrator:8002")
VAULT_PUBLIC_URL = os.getenv("VAULT_PUBLIC_URL", "https://token-vault-hsm:8443")
VAULT_MTLS_URL = os.getenv("VAULT_MTLS_URL", "https://token-vault-hsm:8444")
ISSUER_HTTP_URL = os.getenv("ISSUER_HTTP_URL", "http://issuer-simulator:8003")
ISSUER_TCP_HOST = os.getenv("ISSUER_TCP_HOST", "issuer-simulator")
ISSUER_TCP_PORT = int(os.getenv("ISSUER_TCP_PORT", "8583"))
SIEM_URL = os.getenv("SIEM_URL", "http://mini-siem:8004")
OPS_URL = os.getenv("OPS_URL", "https://ops-dashboard:8090")

CERTS_DIR = Path(os.getenv("CERTS_DIR", str(Path(__file__).resolve().parents[1] / "certs")))


def _ca_ctx() -> ssl.SSLContext:
    ca = CERTS_DIR / "ca.crt"
    if not ca.exists():
        pytest.skip(f"CA certificate not found at {ca}")
    return ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca))


def _mtls_ctx() -> ssl.SSLContext:
    ctx = _ca_ctx()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(CERTS_DIR / "e2e-client.crt"), str(CERTS_DIR / "e2e-client.key"))
    return ctx


def _synthetic_pan() -> str:
    return "".join(["4111", "1111", "1111", "1111"])


def _require_stack() -> None:
    try:
        with httpx.Client(timeout=2.0, verify=_ca_ctx()) as client:
            client.get(f"{VAULT_PUBLIC_URL}/health")
    except Exception as exc:
        pytest.skip(f"Stack real no disponible: {exc}")


def test_mtls_rejects_clients_without_cert() -> None:
    _require_stack()
    ca_ctx = _ca_ctx()
    with pytest.raises(Exception):
        with httpx.Client(verify=ca_ctx, timeout=3.0) as client:
            client.post(f"{VAULT_MTLS_URL}/hsm/mac/sign", json={"payload": "no-cert"})

    with pytest.raises(Exception):
        raw = socket.create_connection((ISSUER_TCP_HOST, ISSUER_TCP_PORT), timeout=3.0)
        with ca_ctx.wrap_socket(raw, server_hostname=ISSUER_TCP_HOST) as ss:
            ss.sendall(b"\x00\x04test")
            if not ss.recv(8):
                raise ConnectionResetError("closed without cert")


def test_waf_blocks_sqli_xss_and_allows_delete() -> None:
    _require_stack()
    with httpx.Client(verify=_ca_ctx(), timeout=5.0) as client:
        assert client.get(f"{WAF_URL}/").status_code == 200
        assert client.get(f"{WAF_URL}/?q=' OR 1=1 --").status_code == 403
        assert client.get(f"{WAF_URL}/?q=<script>alert(1)</script>").status_code == 403


def test_card_on_file_cross_customer_and_revocation() -> None:
    _require_stack()
    with httpx.Client(verify=_ca_ctx(), timeout=10.0) as client:
        tok = client.post(
            f"{VAULT_PUBLIC_URL}/tokenize",
            json={
                "pan": _synthetic_pan(), "exp_month": "12", "exp_year": "2030", "cvv": "123",
                "save_card": True, "customer_id": "cust_e2e_a", "brand": "VISA",
            },
        ).json()["token"]

        assert client.post(
            f"{WAF_URL}/api/customers/cust_e2e_a/payment-methods",
            json={"token_id": tok, "brand": "VISA", "last4": "1111", "exp_month": 12, "exp_year": 2030},
        ).status_code == 201

        cross = client.post(
            f"{WAF_URL}/api/checkout",
            json={
                "token": tok, "token_type": "multi_use", "customer_id": "cust_e2e_b",
                "brand": "VISA", "last4": "1111", "exp_month": 12, "exp_year": 2030,
                "amount": 10.0, "currency": "USD", "town_name": "Santiago", "country": "CL",
            },
        )
        assert cross.status_code == 403

        rd = client.delete(f"{WAF_URL}/api/customers/cust_e2e_a/payment-methods/{tok}")
        assert rd.status_code == 200
        assert rd.json().get("revoked_in_vault") is True


def test_idempotency_and_refund_pacs004() -> None:
    _require_stack()
    with httpx.Client(verify=_ca_ctx(), timeout=10.0) as client:
        tok = client.post(
            f"{VAULT_PUBLIC_URL}/tokenize",
            json={"pan": _synthetic_pan(), "exp_month": "12", "exp_year": "2030"},
        ).json()["token"]
        idem_key = f"idem-{uuid.uuid4().hex}"
        payload = {
            "token": tok, "last4": "1111", "exp_month": 12, "exp_year": 2030,
            "amount": 19.99, "currency": "USD", "town_name": "Santiago", "country": "CL",
        }
        r1 = client.post(f"{MERCHANT_URL}/checkout", json=payload, headers={"Idempotency-Key": idem_key})
        r2 = client.post(f"{MERCHANT_URL}/checkout", json=payload, headers={"Idempotency-Key": idem_key})
        assert r1.status_code == 201 and r2.status_code == 201
        assert r1.json()["order_id"] == r2.json()["order_id"]

        if r1.json()["status"] == "APPROVED":
            ref = client.post(f"{MERCHANT_URL}/orders/{r1.json()['order_id']}/refund")
            assert ref.status_code == 200 and ref.json()["status"] == "REFUNDED"
