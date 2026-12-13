"""Concurrencia y carga básica contra PostgreSQL ACID y merchant-app."""

from __future__ import annotations

import concurrent.futures
import os
import ssl
from pathlib import Path

import httpx
import pytest

MERCHANT_URL = os.getenv("MERCHANT_URL", "http://merchant-app:8000")
VAULT_PUBLIC_URL = os.getenv("VAULT_PUBLIC_URL", "https://token-vault-hsm:8443")
CERTS_DIR = Path(os.getenv("CERTS_DIR", str(Path(__file__).resolve().parents[1] / "certs")))


def test_concurrent_checkouts_no_deadlocks() -> None:
    ca = CERTS_DIR / "ca.crt"
    if not ca.exists():
        pytest.skip("CA certificate missing")
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca))
    try:
        with httpx.Client(verify=ctx, timeout=2.0) as client:
            tok = client.post(
                f"{VAULT_PUBLIC_URL}/tokenize",
                json={"pan": "".join(["4111", "1111", "1111", "1111"]), "exp_month": "12", "exp_year": "2030"},
            ).json()["token"]
    except Exception as exc:
        pytest.skip(f"Stack no disponible: {exc}")

    def _one(i: int) -> int:
        with httpx.Client(verify=ctx, timeout=15.0) as c:
            r = c.post(
                f"{MERCHANT_URL}/checkout",
                json={
                    "token": tok, "last4": "1111", "exp_month": 12, "exp_year": 2030,
                    "amount": 1.0 + i, "currency": "USD", "town_name": "Santiago", "country": "CL",
                },
            )
            return r.status_code

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        statuses = list(pool.map(_one, range(24)))

    assert all(sc == 201 for sc in statuses), f"Unexpected status codes: {statuses}"
