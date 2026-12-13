"""Unit tests for token-vault-hsm: TR-31, KEK/DEK, vault encryption, RBAC, MAC, PIN, MFA."""

from __future__ import annotations

import base64
import logging
import os
import re
import secrets
import sqlite3
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

SERVICE_ROOT = Path(__file__).resolve().parents[1]
if str(SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVICE_ROOT))

from app.config import VaultConfig, _hash_password  # noqa: E402
from app.main import create_app  # noqa: E402
from app.security import generate_totp, redact_pans, validate_luhn  # noqa: E402
from app.tr31 import TR31Error, unwrap_key_tr31, wrap_key_tr31  # noqa: E402


TEST_PAN_VISA = "4532015112830366"  # Valid Luhn
TEST_PAN_INVALID = "4532015112830367"  # Invalid Luhn


@pytest.fixture()
def vault_env(tmp_path):
    kek = secrets.token_bytes(32)
    hmac_key = secrets.token_bytes(32)
    service_token = "svc-iso-orch-" + secrets.token_hex(12)
    admin_password = "AdminVault!StrongPassword2026"
    totp_secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii")
    db_file = str(tmp_path / "vault_test.db")

    cfg = VaultConfig(
        kek_bytes=kek,
        token_hmac_key=hmac_key,
        detokenize_service_token=service_token,
        allowed_detokenize_caller="iso-orchestrator",
        admin_password_hash=_hash_password(admin_password, secrets.token_bytes(16)),
        admin_totp_secret_b32=totp_secret,
        vault_db_path=db_file,
        siem_url="",
    )
    app = create_app(cfg)
    client = TestClient(app)
    return {
        "app": app,
        "client": client,
        "config": cfg,
        "service_token": service_token,
        "admin_password": admin_password,
        "totp_secret": totp_secret,
        "db_file": db_file,
    }


def test_tr31_wrap_unwrap_and_tamper_detection():
    kek = os.urandom(32)
    dek = os.urandom(32)
    block = wrap_key_tr31(kek, dek, key_usage="D0", algorithm="A", mode_of_use="B", key_version="01")
    header, unwrapped = unwrap_key_tr31(kek, block, expected_usage="D0")
    assert header.key_usage == "D0"
    assert unwrapped == dek

    # Enforce usage separation
    with pytest.raises(TR31Error):
        unwrap_key_tr31(kek, block, expected_usage="M3")

    # Cannot wrap KEK as working key
    with pytest.raises(TR31Error):
        wrap_key_tr31(kek, os.urandom(32), key_usage="K0")

    # Tampering with header (changing D0 -> M3) invalidates AAD tag
    tampered = block[:5] + "M3" + block[7:]
    with pytest.raises(TR31Error):
        unwrap_key_tr31(kek, tampered)


def test_tokenize_format_luhn_and_encrypted_at_rest(vault_env):
    client = vault_env["client"]
    app = vault_env["app"]

    # Invalid Luhn rejected
    bad = client.post("/tokenize", json={"pan": TEST_PAN_INVALID, "exp_month": "12", "exp_year": "2029"})
    assert bad.status_code == 422

    # Valid Luhn accepted
    resp = client.post(
        "/tokenize",
        json={"pan": TEST_PAN_VISA, "exp_month": "12", "exp_year": "2029", "cvv": "999"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert re.match(r"^tok_v1_[0-9a-f]{24}$", body["token"])
    assert body["last4"] == "0366"
    assert "pan" not in body
    assert "cvv" not in body

    # Verify raw PAN does not exist in SQLite storage and CVV is never persisted (Req. 3.3.1.2)
    raw_db = Path(vault_env["db_file"]).read_bytes()
    assert TEST_PAN_VISA.encode("ascii") not in raw_db
    with sqlite3.connect(vault_env["db_file"]) as conn:
        columns = [row[1].lower() for row in conn.execute("PRAGMA table_info(vault_records)").fetchall()]
        assert "cvv" not in columns
        assert "cvc" not in columns
        rows = conn.execute("SELECT token, brand, last4, exp_month, exp_year, token_type, customer_id FROM vault_records").fetchall()
        assert len(rows) == 1
        assert all("999" not in str(val) for val in rows[0])
    detok = client.post(
        "/detokenize",
        json={"token": body["token"]},
        headers={"Authorization": f"Bearer {vault_env['service_token']}"},
    )
    assert detok.status_code == 200
    assert "cvv" not in detok.json()
    assert app.state.vault.count_records() == 1


def test_detokenize_restricted_to_iso_orchestrator(vault_env):
    client = vault_env["client"]
    token = client.post("/tokenize", json={"pan": TEST_PAN_VISA}).json()["token"]

    # No credentials -> 403
    assert client.post("/detokenize", json={"token": token}).status_code == 403

    # Wrong token -> 403
    assert (
        client.post(
            "/detokenize",
            json={"token": token},
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 403
    )

    # Wrong caller service name -> 403
    assert (
        client.post(
            "/detokenize",
            json={"token": token},
            headers={
                "X-Service-Token": vault_env["service_token"],
                "X-Service-Name": "merchant-app",
            },
        ).status_code
        == 403
    )

    # Valid iso-orchestrator credentials -> 200 with PAN
    ok = client.post(
        "/detokenize",
        json={"token": token},
        headers={
            "Authorization": f"Bearer {vault_env['service_token']}",
            "X-Service-Name": "iso-orchestrator",
        },
    )
    assert ok.status_code == 200
    assert ok.json()["pan"] == TEST_PAN_VISA


def test_hsm_mac_sign_and_verify_detects_tampering(vault_env):
    client = vault_env["client"]
    iso_payload = "0200B2200000001000000000000000000000000000010000"

    sign_resp = client.post("/hsm/mac/sign", json={"payload": iso_payload, "mac_type": "DE64"})
    assert sign_resp.status_code == 200
    mac = sign_resp.json()["mac"]
    assert len(mac) == 16

    verify_ok = client.post(
        "/hsm/mac/verify",
        json={"payload": iso_payload, "mac": mac, "mac_type": "DE64"},
    )
    assert verify_ok.status_code == 200
    assert verify_ok.json()["valid"] is True

    # Alter 1 digit in amount field -> MAC must fail
    tampered_payload = iso_payload[:-1] + "1"
    verify_bad = client.post(
        "/hsm/mac/verify",
        json={"payload": tampered_payload, "mac": mac, "mac_type": "DE64"},
    )
    assert verify_bad.status_code == 200
    assert verify_bad.json()["valid"] is False


def test_hsm_pinblock_generate_and_verify(vault_env):
    client = vault_env["client"]
    gen = client.post(
        "/hsm/pinblock",
        json={"action": "generate", "pan": TEST_PAN_VISA, "pin": "4321"},
    )
    assert gen.status_code == 200
    data = gen.json()
    assert "pin_block" in data and "pvv" in data

    ver_ok = client.post(
        "/hsm/pinblock",
        json={
            "action": "verify",
            "pan": TEST_PAN_VISA,
            "pin": "4321",
            "pin_block": data["pin_block"],
            "expected_pvv": data["pvv"],
        },
    )
    assert ver_ok.status_code == 200
    assert ver_ok.json()["valid"] is True

    ver_bad = client.post(
        "/hsm/pinblock",
        json={
            "action": "verify",
            "pan": TEST_PAN_VISA,
            "pin": "9999",
            "pin_block": data["pin_block"],
            "expected_pvv": data["pvv"],
        },
    )
    assert ver_bad.status_code == 200
    assert ver_bad.json()["valid"] is False


def test_admin_mfa_and_dek_rotation_preserves_old_tokens(vault_env):
    client = vault_env["client"]
    tok = client.post("/tokenize", json={"pan": TEST_PAN_VISA}).json()["token"]
    valid_totp = generate_totp(vault_env["totp_secret"])

    # Password < 12 chars rejected
    short_pw = client.post(
        "/admin/keys/rotate-dek",
        json={"password": "short", "totp_code": valid_totp},
    )
    assert short_pw.status_code == 403

    # Wrong TOTP rejected
    bad_totp = client.post(
        "/admin/keys/rotate-dek",
        json={"password": vault_env["admin_password"], "totp_code": "000000"},
    )
    assert bad_totp.status_code in (401, 403)

    # Valid password >= 12 chars + TOTP rotates DEK
    rot = client.post(
        "/admin/keys/rotate-dek",
        json={"password": vault_env["admin_password"], "totp_code": valid_totp},
    )
    assert rot.status_code == 200
    assert rot.json()["key_id"] == "dek-02"
    assert rot.json()["key_usage"] == "D0"

    # Old token encrypted with dek-01 still detokenizes properly
    detok = client.post(
        "/detokenize",
        json={"token": tok},
        headers={"X-Service-Token": vault_env["service_token"]},
    )
    assert detok.status_code == 200
    assert detok.json()["pan"] == TEST_PAN_VISA


def test_logs_never_leak_pan(vault_env, caplog):
    client = vault_env["client"]
    with caplog.at_level(logging.INFO, logger="token-vault-hsm"):
        tok = client.post("/tokenize", json={"pan": TEST_PAN_VISA, "cvv": "123"}).json()["token"]
        client.post(
            "/detokenize",
            json={"token": tok},
            headers={"X-Service-Token": vault_env["service_token"]},
        )

    assert TEST_PAN_VISA not in caplog.text
    assert validate_luhn(TEST_PAN_VISA)
    assert redact_pans(f"leaked pan {TEST_PAN_VISA}") == "leaked pan ************0366"
