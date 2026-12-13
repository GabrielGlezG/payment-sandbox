"""PostgreSQL 16 ACID ledger repository for issuer-simulator."""

from __future__ import annotations

import hashlib
import logging
import secrets
import uuid
from typing import Any

import asyncpg

logger = logging.getLogger("issuer-simulator.ledger")

CURRENCY_MAP = {
    "840": "USD",
    "152": "CLP",
    "978": "EUR",
}


class PostgresLedger:
    """ACID ledger backing 0200 authorizations (DEBIT_HOLD) and 0420 idempotent reversals."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn
        self._pool: asyncpg.Pool | None = None

    async def connect(self) -> None:
        self._pool = await asyncpg.create_pool(dsn=self._dsn, min_size=1, max_size=10)
        logger.info("Connected to PostgreSQL ACID ledger")

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    def _require_pool(self) -> asyncpg.Pool:
        if self._pool is None:
            raise RuntimeError("PostgreSQL pool is not initialized")
        return self._pool

    @staticmethod
    def _derive_pan_ref(pan: str) -> tuple[str, str]:
        """Never store raw PAN in issuer-db; derive deterministic surrogate token + last4."""
        digits = "".join(ch for ch in pan if ch.isdigit())
        last4 = digits[-4:] if len(digits) >= 4 else "0000"
        digest = hashlib.sha256(f"issuer-acct:{digits}".encode("ascii")).hexdigest()[:24]
        return f"tok_v1_{digest}", last4

    @staticmethod
    def _parse_uetr(uetr: str | None) -> uuid.UUID | None:
        if not uetr:
            return None
        try:
            return uuid.UUID(str(uetr).strip())
        except ValueError:
            return None

    async def authorize_0200(
        self,
        *,
        stan: str,
        rrn: str,
        pan_or_token: str,
        amount_minor: int,
        currency_code: str,
        mac_verified: bool,
        uetr: str | None = None,
    ) -> tuple[str, str | None]:
        """Execute ACID authorization hold with SELECT ... FOR UPDATE, handling early 0420 race safely."""
        pool = self._require_pool()
        ccy = CURRENCY_MAP.get(currency_code, currency_code[:3].upper() if currency_code else "USD")
        uetr_uuid = self._parse_uetr(uetr)
        s_stan = stan.ljust(6)[:6]
        s_rrn = rrn.ljust(12)[:12]
        if pan_or_token.startswith("tok_v1_"):
            pan_token = pan_or_token
            last4 = "0000"
        else:
            pan_token, last4 = self._derive_pan_ref(pan_or_token)

        async with pool.acquire() as conn:
            async with conn.transaction():
                existing = await conn.fetchrow(
                    "SELECT response_code, auth_code FROM transactions WHERE stan = $1 AND rrn = $2 AND mti = '0200'",
                    s_stan,
                    s_rrn,
                )
                if existing:
                    return existing["response_code"], existing["auth_code"]

                early_rev = await conn.fetchrow(
                    "SELECT tx_id FROM transactions WHERE stan = $1 AND rrn = $2 AND mti = '0420' FOR UPDATE",
                    s_stan,
                    s_rrn,
                )

                acct = await conn.fetchrow(
                    "SELECT account_id, balance_minor, held_minor, status FROM accounts WHERE pan_token = $1 FOR UPDATE",
                    pan_token,
                )
                if acct is None:
                    acct = await conn.fetchrow(
                        """
                        INSERT INTO accounts (pan_token, last4, currency, balance_minor, held_minor, status)
                        VALUES ($1, $2, $3, $4, 0, 'ACTIVE')
                        RETURNING account_id, balance_minor, held_minor, status
                        """,
                        pan_token,
                        last4,
                        ccy,
                        10_000_000,
                    )

                available = int(acct["balance_minor"]) - int(acct["held_minor"])
                if acct["status"] != "ACTIVE" or available < amount_minor:
                    await conn.execute(
                        """
                        INSERT INTO transactions (stan, rrn, mti, uetr, account_id, amount_minor, currency, auth_code, response_code, status, mac_verified)
                        VALUES ($1, $2, '0200', $3, $4, $5, $6, NULL, '51', 'DECLINED', $7)
                        """,
                        s_stan,
                        s_rrn,
                        uetr_uuid,
                        acct["account_id"],
                        max(amount_minor, 1),
                        ccy,
                        mac_verified,
                    )
                    return "51", None

                auth_code = f"{secrets.randbelow(900000) + 100000:06d}"

                if early_rev is not None:
                    # 0420 arrived before late 0200 finished: record both legs atomically with net hold = 0
                    bal_after_hold = int(acct["balance_minor"]) - (int(acct["held_minor"]) + amount_minor)
                    bal_after_rev = int(acct["balance_minor"]) - int(acct["held_minor"])
                    tx_row = await conn.fetchrow(
                        """
                        INSERT INTO transactions (stan, rrn, mti, uetr, account_id, amount_minor, currency, auth_code, response_code, status, mac_verified)
                        VALUES ($1, $2, '0200', $3, $4, $5, $6, $7, '00', 'REVERSED', $8)
                        RETURNING tx_id
                        """,
                        s_stan,
                        s_rrn,
                        uetr_uuid,
                        acct["account_id"],
                        amount_minor,
                        ccy,
                        auth_code,
                        mac_verified,
                    )
                    await conn.execute(
                        "UPDATE transactions SET account_id = $1, original_tx_id = $2, uetr = COALESCE(uetr, $3) WHERE tx_id = $4",
                        acct["account_id"],
                        tx_row["tx_id"],
                        uetr_uuid,
                        early_rev["tx_id"],
                    )
                    await conn.execute(
                        "INSERT INTO ledger_entries (tx_id, account_id, entry_type, amount_minor, balance_after) VALUES ($1, $2, 'DEBIT_HOLD', $3, $4)",
                        tx_row["tx_id"],
                        acct["account_id"],
                        amount_minor,
                        bal_after_hold,
                    )
                    await conn.execute(
                        "INSERT INTO ledger_entries (tx_id, account_id, entry_type, amount_minor, balance_after) VALUES ($1, $2, 'CREDIT_REVERSAL', $3, $4)",
                        early_rev["tx_id"],
                        acct["account_id"],
                        amount_minor,
                        bal_after_rev,
                    )
                    return "00", auth_code

                new_held = int(acct["held_minor"]) + amount_minor
                balance_after = int(acct["balance_minor"]) - new_held

                await conn.execute(
                    "UPDATE accounts SET held_minor = $1, updated_at_utc = NOW() WHERE account_id = $2",
                    new_held,
                    acct["account_id"],
                )
                tx_row = await conn.fetchrow(
                    """
                    INSERT INTO transactions (stan, rrn, mti, uetr, account_id, amount_minor, currency, auth_code, response_code, status, mac_verified)
                    VALUES ($1, $2, '0200', $3, $4, $5, $6, $7, '00', 'AUTHORIZED', $8)
                    RETURNING tx_id
                    """,
                    s_stan,
                    s_rrn,
                    uetr_uuid,
                    acct["account_id"],
                    amount_minor,
                    ccy,
                    auth_code,
                    mac_verified,
                )
                await conn.execute(
                    """
                    INSERT INTO ledger_entries (tx_id, account_id, entry_type, amount_minor, balance_after)
                    VALUES ($1, $2, 'DEBIT_HOLD', $3, $4)
                    """,
                    tx_row["tx_id"],
                    acct["account_id"],
                    amount_minor,
                    balance_after,
                )
                return "00", auth_code

    async def reverse_0420(
        self,
        *,
        stan: str,
        rrn: str,
        amount_minor: int,
        currency_code: str,
        mac_verified: bool,
        uetr: str | None = None,
    ) -> str:
        """Execute idempotent ACID reversal releasing DEBIT_HOLD."""
        pool = self._require_pool()
        ccy = CURRENCY_MAP.get(currency_code, currency_code[:3].upper() if currency_code else "USD")
        uetr_uuid = self._parse_uetr(uetr)
        s_stan = stan.ljust(6)[:6]
        s_rrn = rrn.ljust(12)[:12]

        async with pool.acquire() as conn:
            async with conn.transaction():
                already_rev = await conn.fetchrow(
                    "SELECT tx_id FROM transactions WHERE stan = $1 AND rrn = $2 AND mti = '0420'",
                    s_stan,
                    s_rrn,
                )
                if already_rev:
                    return "00"

                orig = await conn.fetchrow(
                    "SELECT tx_id, uetr, account_id, amount_minor, currency, status FROM transactions WHERE stan = $1 AND rrn = $2 AND mti = '0200' FOR UPDATE",
                    s_stan,
                    s_rrn,
                )
                if orig is None:
                    # Record orphan reversal safely; late 0200 will reconcile atomically
                    await conn.execute(
                        """
                        INSERT INTO transactions (stan, rrn, mti, uetr, account_id, amount_minor, currency, auth_code, response_code, status, mac_verified)
                        VALUES ($1, $2, '0420', $3, NULL, $4, $5, NULL, '00', 'REVERSED', $6)
                        """,
                        s_stan,
                        s_rrn,
                        uetr_uuid,
                        max(amount_minor, 1),
                        ccy,
                        mac_verified,
                    )
                    return "00"

                rev_tx = await conn.fetchrow(
                    """
                    INSERT INTO transactions (stan, rrn, mti, uetr, account_id, amount_minor, currency, auth_code, response_code, status, mac_verified, original_tx_id)
                    VALUES ($1, $2, '0420', $3, $4, $5, $6, NULL, '00', 'REVERSED', $7, $8)
                    RETURNING tx_id
                    """,
                    s_stan,
                    s_rrn,
                    uetr_uuid or orig["uetr"],
                    orig["account_id"],
                    orig["amount_minor"],
                    orig["currency"],
                    mac_verified,
                    orig["tx_id"],
                )

                if orig["status"] == "AUTHORIZED" and orig["account_id"] is not None:
                    acct = await conn.fetchrow(
                        "SELECT balance_minor, held_minor FROM accounts WHERE account_id = $1 FOR UPDATE",
                        orig["account_id"],
                    )
                    new_held = max(0, int(acct["held_minor"]) - int(orig["amount_minor"]))
                    balance_after = int(acct["balance_minor"]) - new_held
                    await conn.execute(
                        "UPDATE accounts SET held_minor = $1, updated_at_utc = NOW() WHERE account_id = $2",
                        new_held,
                        orig["account_id"],
                    )
                    await conn.execute(
                        "UPDATE transactions SET status = 'REVERSED' WHERE tx_id = $1",
                        orig["tx_id"],
                    )
                    await conn.execute(
                        """
                        INSERT INTO ledger_entries (tx_id, account_id, entry_type, amount_minor, balance_after)
                        VALUES ($1, $2, 'CREDIT_REVERSAL', $3, $4)
                        """,
                        rev_tx["tx_id"],
                        orig["account_id"],
                        orig["amount_minor"],
                        balance_after,
                    )
                return "00"

    async def set_control(self, *, delay_ms: int | None = None, mac_verifier_on: bool | None = None) -> None:
        pool = self._require_pool()
        async with pool.acquire() as conn:
            if delay_ms is not None:
                await conn.execute(
                    "UPDATE simulator_controls SET delay_ms = $1, updated_at_utc = NOW() WHERE id = 1",
                    delay_ms,
                )
            if mac_verifier_on is not None:
                await conn.execute(
                    "UPDATE simulator_controls SET mac_verifier_on = $1, updated_at_utc = NOW() WHERE id = 1",
                    mac_verifier_on,
                )

    async def get_summary(self) -> dict[str, Any]:
        pool = self._require_pool()
        async with pool.acquire() as conn:
            acct_row = await conn.fetchrow(
                "SELECT COUNT(*) AS accounts, COALESCE(SUM(balance_minor), 0) AS total_balance, COALESCE(SUM(held_minor), 0) AS total_held FROM accounts"
            )
            tx_row = await conn.fetchrow(
                """
                SELECT
                    COUNT(*) FILTER (WHERE mti = '0200' AND status = 'AUTHORIZED') AS authorized,
                    COUNT(*) FILTER (WHERE mti = '0200' AND status = 'DECLINED') AS declined,
                    COUNT(*) FILTER (WHERE mti = '0420') AS reversals
                FROM transactions
                """
            )
            recent = await conn.fetch(
                "SELECT stan, rrn, mti, amount_minor, currency, response_code, status, created_at_utc FROM transactions ORDER BY created_at_utc DESC LIMIT 20"
            )
        return {
            "backend": "postgresql",
            "accounts": int(acct_row["accounts"]),
            "total_balance_minor": int(acct_row["total_balance"]),
            "total_held_minor": int(acct_row["total_held"]),
            "authorized_count": int(tx_row["authorized"]),
            "declined_count": int(tx_row["declined"]),
            "reversed_count": int(tx_row["reversals"]),
            "recent_transactions": [
                {
                    "stan": r["stan"].strip(),
                    "rrn": r["rrn"].strip(),
                    "mti": r["mti"],
                    "amount_minor": int(r["amount_minor"]),
                    "currency": r["currency"].strip(),
                    "response_code": r["response_code"].strip(),
                    "status": r["status"],
                    "created_at_utc": r["created_at_utc"].isoformat(),
                }
                for r in recent
            ],
        }
