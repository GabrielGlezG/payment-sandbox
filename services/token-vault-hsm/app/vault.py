"""Card Data Vault with field-level AES-GCM encryption and single_use / multi_use tok_v1 tokens."""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.hsm import SimulatedHSM
from app.security import validate_luhn


def detect_brand(pan: str) -> str:
    """Return card brand from BIN digits."""
    if pan.startswith("4"):
        return "VISA"
    if pan[:2] in {"51", "52", "53", "54", "55"} or (len(pan) >= 4 and 2221 <= int(pan[:4]) <= 2720):
        return "MASTERCARD"
    if pan[:2] in {"34", "37"}:
        return "AMEX"
    return "TARJETA"


class CardDataVault:
    """Stores PAN encrypted at rest using DEKs managed by SimulatedHSM. Never stores CVV."""

    def __init__(self, hsm: SimulatedHSM, token_hmac_key: bytes, db_path: str = ":memory:") -> None:
        self._hsm = hsm
        self._token_hmac_key = token_hmac_key
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=10.0)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vault_records (
                    token TEXT PRIMARY KEY,
                    encrypted_pan TEXT NOT NULL,
                    dek_id TEXT NOT NULL,
                    last4 TEXT NOT NULL,
                    exp_month TEXT,
                    exp_year TEXT,
                    token_type TEXT NOT NULL DEFAULT 'single_use',
                    customer_id TEXT,
                    brand TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            # Safe schema migration for existing persistent vault.db
            existing_cols = {
                row[1] for row in self._conn.execute("PRAGMA table_info(vault_records)").fetchall()
            }
            for col_name, col_def in (
                ("token_type", "TEXT NOT NULL DEFAULT 'single_use'"),
                ("customer_id", "TEXT"),
                ("brand", "TEXT"),
                ("revoked_at", "TEXT"),
            ):
                if col_name not in existing_cols:
                    try:
                        self._conn.execute(f"ALTER TABLE vault_records ADD COLUMN {col_name} {col_def}")
                    except sqlite3.OperationalError:
                        pass
            self._conn.commit()

    def _generate_token(self, pan: str, token_type: str = "single_use", customer_id: Optional[str] = None) -> str:
        if token_type == "multi_use" and customer_id:
            material = f"multi:{customer_id}:{pan}".encode("ascii")
        else:
            material = pan.encode("ascii")
        digest = hmac.new(self._token_hmac_key, material, hashlib.sha256).hexdigest()
        return f"tok_v1_{digest[:24]}"

    def tokenize(
        self,
        pan: str,
        exp_month: Optional[str] = None,
        exp_year: Optional[str] = None,
        token_type: str = "single_use",
        customer_id: Optional[str] = None,
        brand: Optional[str] = None,
    ) -> dict:
        clean_pan = pan.strip()
        if not validate_luhn(clean_pan):
            raise ValueError("Invalid PAN (Luhn check or length failed)")

        effective_type = "multi_use" if token_type == "multi_use" else "single_use"
        effective_customer = customer_id.strip() if customer_id and customer_id.strip() else None
        if effective_type == "multi_use" and not effective_customer:
            raise ValueError("customer_id is required for multi_use tokens")

        effective_brand = (brand.strip().upper() if brand and brand.strip() else detect_brand(clean_pan))
        token = self._generate_token(clean_pan, token_type=effective_type, customer_id=effective_customer)
        dek_id, dek_bytes = self._hsm.get_dek()
        nonce = os.urandom(12)
        ciphertext = AESGCM(dek_bytes).encrypt(
            nonce,
            clean_pan.encode("ascii"),
            token.encode("ascii"),
        )
        encrypted_pan_hex = (nonce + ciphertext).hex()
        last4 = clean_pan[-4:]
        created_at = datetime.now(timezone.utc).isoformat()

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO vault_records (
                    token, encrypted_pan, dek_id, last4, exp_month, exp_year,
                    token_type, customer_id, brand, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(token) DO UPDATE SET
                    encrypted_pan = excluded.encrypted_pan,
                    dek_id = excluded.dek_id,
                    exp_month = COALESCE(excluded.exp_month, vault_records.exp_month),
                    exp_year = COALESCE(excluded.exp_year, vault_records.exp_year),
                    token_type = excluded.token_type,
                    customer_id = COALESCE(excluded.customer_id, vault_records.customer_id),
                    brand = COALESCE(excluded.brand, vault_records.brand)
                """,
                (
                    token,
                    encrypted_pan_hex,
                    dek_id,
                    last4,
                    exp_month,
                    exp_year,
                    effective_type,
                    effective_customer,
                    effective_brand,
                    created_at,
                ),
            )
            self._conn.commit()

        return {
            "token": token,
            "token_type": effective_type,
            "customer_id": effective_customer,
            "brand": effective_brand,
            "last4": last4,
            "exp_month": exp_month,
            "exp_year": exp_year,
        }

    def detokenize(self, token: str) -> dict:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT token, encrypted_pan, dek_id, last4, exp_month, exp_year,
                       token_type, customer_id, brand, revoked_at
                FROM vault_records
                WHERE token = ?
                """,
                (token,),
            ).fetchone()

        if row is None:
            raise KeyError("Token not found")

        _, encrypted_pan_hex, dek_id, last4, exp_month, exp_year, token_type, customer_id, brand, revoked_at = row
        if revoked_at:
            raise PermissionError("Token has been revoked")
        _, dek_bytes = self._hsm.get_dek(dek_id)
        raw = bytes.fromhex(encrypted_pan_hex)
        nonce, ciphertext = raw[:12], raw[12:]
        pan = AESGCM(dek_bytes).decrypt(nonce, ciphertext, token.encode("ascii")).decode("ascii")

        return {
            "token": token,
            "pan": pan,
            "last4": last4,
            "exp_month": exp_month,
            "exp_year": exp_year,
            "token_type": token_type,
            "customer_id": customer_id,
            "brand": brand,
        }

    def revoke(self, token: str, customer_id: Optional[str] = None) -> bool:
        """Mark a token as revoked (revoked_at UTC). Returns True if revoked."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            if customer_id:
                cur = self._conn.execute(
                    "UPDATE vault_records SET revoked_at = ? WHERE token = ? AND (customer_id = ? OR customer_id IS NULL)",
                    (now, token, customer_id),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE vault_records SET revoked_at = ? WHERE token = ?",
                    (now, token),
                )
            self._conn.commit()
            return cur.rowcount > 0

    def count_records(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM vault_records").fetchone()
            return int(row[0]) if row else 0
