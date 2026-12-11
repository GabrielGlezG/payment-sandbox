"""Unit tests for merchant-app (:8000, PCI DSS Out-of-Scope)."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

SERVICE_ROOT = Path(__file__).resolve().parents[1]
for mod_name in list(sys.modules):
    if mod_name == "app" or mod_name.startswith("app."):
        del sys.modules[mod_name]
sys.path.insert(0, str(SERVICE_ROOT))

from app import main as merchant_main  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("MERCHANT_DB_PATH", str(tmp_path / "merchant_orders.db"))
    monkeypatch.setenv("MINI_SIEM_URL", "http://127.0.0.1:19999")
    return TestClient(app)


def _synthetic_pan() -> str:
    return "".join(["4111", "1111", "1111", "1111"])


def test_checkout_token_only_and_get_order(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = "tok_v1_9f8a7b6c5d4e3f2a1b0c9d8e"
    sent_xmls: list[str] = []

    def _fake_orch(xml: str) -> str:
        sent_xmls.append(xml)
        return "APPROVED"

    monkeypatch.setattr(merchant_main, "_send_to_orchestrator", _fake_orch)
    resp = client.post(
        "/checkout",
        json={
            "token": token,
            "last4": "1111",
            "exp_month": 12,
            "exp_year": 2030,
            "amount": 150.50,
            "currency": "USD",
            "merchant_name": "Tienda Demo",
            "town_name": "Santiago",
            "country": "CL",
        },
    )
    assert resp.status_code == 201
    order = resp.json()
    assert order["token"] == token
    assert order["last4"] == "1111"
    assert order["status"] == "APPROVED"
    assert len(sent_xmls) == 1
    assert token in sent_xmls[0]
    assert "<UETR>" in sent_xmls[0]

    get_resp = client.get(f"/orders/{order['order_id']}")
    assert get_resp.status_code == 200
    assert get_resp.json()["order_id"] == order["order_id"]

    # Verify SQLite schema contains no PAN/CVV/PIN columns
    conn = sqlite3.connect(tmp_path / "merchant_orders.db")
    cols = {row[1].lower() for row in conn.execute("PRAGMA table_info(orders)")}
    conn.close()
    assert {"pan", "cvv", "pin", "card_number"}.isdisjoint(cols)


def test_checkout_rejects_pan_cvv_pin_and_luhn_smuggling(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = "tok_v1_9f8a7b6c5d4e3f2a1b0c9d8e"
    pan = _synthetic_pan()
    siem_calls: list[tuple] = []
    monkeypatch.setattr(merchant_main, "_emit_siem_event", lambda *a, **kw: siem_calls.append((a, kw)))

    r_pan = client.post(
        "/checkout",
        json={
            "token": token,
            "last4": "1111",
            "amount": 10.0,
            "pan": pan,
        },
    )
    assert r_pan.status_code == 400
    assert len(siem_calls) >= 1

    r_cvv = client.post(
        "/checkout",
        json={
            "token": token,
            "last4": "1111",
            "amount": 10.0,
            "cvv": "123",
        },
    )
    assert r_cvv.status_code == 400

    r_luhn = client.post(
        "/checkout",
        json={
            "token": token,
            "last4": "1111",
            "amount": 10.0,
            "metadata": {"note": f"card {pan}"},
        },
    )
    assert r_luhn.status_code == 400


def test_merchant_app_has_no_decryption_libs_or_detokenize_calls() -> None:
    req_text = (SERVICE_ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
    for forbidden in ("cryptography", "pycryptodome", "pycryptodomex", "fernet"):
        assert forbidden not in req_text

    app_code = "\n".join(
        p.read_text(encoding="utf-8") for p in (SERVICE_ROOT / "app").rglob("*.py")
    ).lower()
    assert "/detokenize" not in app_code
    assert "cde_net" not in app_code
