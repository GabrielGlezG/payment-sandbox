"""Persistent SQLite transaction ledger for camt.053 reconciliation, STAN sequence, and Idempotency-Key cache."""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Optional


@dataclass
class LedgerEntry:
    """Sanitized transaction record (never stores PAN, CVV, or PIN)."""

    uetr: str
    msg_id: str
    end_to_end_id: str
    amount: Decimal
    currency: str
    tx_status: str
    de39: str
    stan: str
    rrn: str
    cdt_dbt_ind: str = "DBIT"
    truncations: list[dict] = field(default_factory=list)
    created_at_utc: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    def to_dict(self) -> dict:
        return {
            "uetr": self.uetr,
            "msg_id": self.msg_id,
            "end_to_end_id": self.end_to_end_id,
            "amount": str(self.amount),
            "currency": self.currency,
            "tx_status": self.tx_status,
            "de39": self.de39,
            "stan": self.stan,
            "rrn": self.rrn,
            "cdt_dbt_ind": self.cdt_dbt_ind,
            "truncations": self.truncations,
            "created_at_utc": self.created_at_utc,
        }


class TransactionLedger:
    """Thread-safe persistent ledger for camt.053 statements, STAN counter, and idempotency."""

    def __init__(self, db_path: str = ":memory:") -> None:
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ledger_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    uetr TEXT NOT NULL,
                    msg_id TEXT NOT NULL,
                    end_to_end_id TEXT NOT NULL,
                    amount TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    tx_status TEXT NOT NULL,
                    de39 TEXT NOT NULL,
                    stan TEXT NOT NULL,
                    rrn TEXT NOT NULL,
                    cdt_dbt_ind TEXT NOT NULL DEFAULT 'DBIT',
                    truncations_json TEXT NOT NULL DEFAULT '[]',
                    created_at_utc TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS stan_sequence (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    current_val INTEGER NOT NULL
                )
                """
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO stan_sequence (id, current_val) VALUES (1, 100000)"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS idempotency_cache (
                    idempotency_key TEXT PRIMARY KEY,
                    status_code INTEGER NOT NULL,
                    content_type TEXT NOT NULL,
                    body TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def next_stan(self) -> str:
        with self._lock:
            row = self._conn.execute("SELECT current_val FROM stan_sequence WHERE id = 1").fetchone()
            nxt = ((int(row[0]) if row else 100000) + 1) % 1_000_000
            if nxt == 0:
                nxt = 1
            self._conn.execute("UPDATE stan_sequence SET current_val = ? WHERE id = 1", (nxt,))
            self._conn.commit()
            return f"{nxt:06d}"

    def get_idempotent(self, key: str) -> Optional[tuple[int, str, str]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT status_code, content_type, body FROM idempotency_cache WHERE idempotency_key = ?",
                (key,),
            ).fetchone()
        if row is None:
            return None
        return int(row[0]), str(row[1]), str(row[2])

    def save_idempotent(self, key: str, status_code: int, content_type: str, body: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO idempotency_cache (idempotency_key, status_code, content_type, body, created_at_utc)
                VALUES (?, ?, ?, ?, ?)
                """,
                (key, status_code, content_type, body, now),
            )
            self._conn.commit()

    def record(self, entry: LedgerEntry) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ledger_entries (
                    uetr, msg_id, end_to_end_id, amount, currency, tx_status,
                    de39, stan, rrn, cdt_dbt_ind, truncations_json, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.uetr,
                    entry.msg_id,
                    entry.end_to_end_id,
                    str(entry.amount),
                    entry.currency,
                    entry.tx_status,
                    entry.de39,
                    entry.stan,
                    entry.rrn,
                    entry.cdt_dbt_ind,
                    json.dumps(entry.truncations),
                    entry.created_at_utc,
                ),
            )
            self._conn.commit()

    def get_by_uetr(self, uetr: str) -> Optional[LedgerEntry]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT uetr, msg_id, end_to_end_id, amount, currency, tx_status,
                       de39, stan, rrn, cdt_dbt_ind, truncations_json, created_at_utc
                FROM ledger_entries WHERE uetr = ? ORDER BY id DESC LIMIT 1
                """,
                (uetr,),
            ).fetchone()
        if row is None:
            return None
        return LedgerEntry(
            uetr=row[0], msg_id=row[1], end_to_end_id=row[2], amount=Decimal(row[3]),
            currency=row[4], tx_status=row[5], de39=row[6], stan=row[7], rrn=row[8],
            cdt_dbt_ind=row[9], truncations=json.loads(row[10]), created_at_utc=row[11],
        )

    def list_entries(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT uetr, msg_id, end_to_end_id, amount, currency, tx_status,
                       de39, stan, rrn, cdt_dbt_ind, truncations_json, created_at_utc
                FROM ledger_entries ORDER BY id ASC
                """
            ).fetchall()
        return [
            {
                "uetr": r[0], "msg_id": r[1], "end_to_end_id": r[2], "amount": r[3],
                "currency": r[4], "tx_status": r[5], "de39": r[6], "stan": r[7],
                "rrn": r[8], "cdt_dbt_ind": r[9], "truncations": json.loads(r[10]),
                "created_at_utc": r[11],
            }
            for r in rows
        ]

    def clear(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM ledger_entries")
            self._conn.execute("DELETE FROM idempotency_cache")
            self._conn.commit()
