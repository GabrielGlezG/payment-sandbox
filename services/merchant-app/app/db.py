"""SQLite persistence for merchant-app (strictly token-only, zero CHD/SAD)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from .models import OrderRecord


class OrderDatabase:
    """Local SQLite store for commercial orders using only token and last4."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS orders (
                    order_id TEXT PRIMARY KEY,
                    token TEXT NOT NULL,
                    last4 TEXT NOT NULL,
                    exp_month INTEGER NOT NULL,
                    exp_year INTEGER NOT NULL,
                    amount REAL NOT NULL,
                    currency TEXT NOT NULL,
                    uetr TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def save_order(self, order: OrderRecord) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO orders (
                    order_id, token, last4, exp_month, exp_year,
                    amount, currency, uetr, status, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    order.order_id,
                    order.token,
                    order.last4,
                    order.exp_month,
                    order.exp_year,
                    order.amount,
                    order.currency,
                    order.uetr,
                    order.status,
                    order.created_at_utc,
                ),
            )
            conn.commit()

    def get_order(self, order_id: str) -> OrderRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM orders WHERE order_id = ?",
                (order_id,),
            ).fetchone()
        if row is None:
            return None
        return OrderRecord(**dict(row))
