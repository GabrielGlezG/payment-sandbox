"""SQLite persistence for merchant-app (strictly token-only, zero CHD/SAD)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from .models import OrderRecord, SavedPaymentMethodRecord


class OrderDatabase:
    """Local SQLite store for commercial orders and saved payment methods (token + last4 only)."""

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
                    customer_id TEXT,
                    token_type TEXT NOT NULL DEFAULT 'single_use',
                    created_at_utc TEXT NOT NULL
                )
                """
            )
            existing_order_cols = {
                row[1] for row in conn.execute("PRAGMA table_info(orders)").fetchall()
            }
            if "customer_id" not in existing_order_cols:
                conn.execute("ALTER TABLE orders ADD COLUMN customer_id TEXT")
            if "token_type" not in existing_order_cols:
                conn.execute("ALTER TABLE orders ADD COLUMN token_type TEXT NOT NULL DEFAULT 'single_use'")

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS saved_payment_methods (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    customer_id TEXT NOT NULL,
                    token_id TEXT NOT NULL,
                    brand TEXT NOT NULL,
                    last4 CHAR(4) NOT NULL,
                    exp_month INTEGER NOT NULL,
                    exp_year INTEGER NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    UNIQUE (customer_id, token_id)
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
                    amount, currency, uetr, status, customer_id, token_type, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    order.customer_id,
                    order.token_type,
                    order.created_at_utc,
                ),
            )
            conn.commit()

    def get_order(self, order_id: str) -> OrderRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM orders WHERE order_id = ?", (order_id,)).fetchone()
        if row is None:
            return None
        return OrderRecord(**dict(row))

    def save_payment_method(self, record: SavedPaymentMethodRecord) -> SavedPaymentMethodRecord:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO saved_payment_methods (
                    customer_id, token_id, brand, last4, exp_month, exp_year, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(customer_id, token_id) DO UPDATE SET
                    brand = excluded.brand,
                    exp_month = excluded.exp_month,
                    exp_year = excluded.exp_year
                """,
                (
                    record.customer_id,
                    record.token_id,
                    record.brand,
                    record.last4,
                    record.exp_month,
                    record.exp_year,
                    record.created_at_utc,
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM saved_payment_methods WHERE customer_id = ? AND token_id = ?",
                (record.customer_id, record.token_id),
            ).fetchone()
        return SavedPaymentMethodRecord(**dict(row))

    def list_payment_methods(self, customer_id: str) -> list[SavedPaymentMethodRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM saved_payment_methods WHERE customer_id = ? ORDER BY created_at_utc DESC",
                (customer_id,),
            ).fetchall()
        return [SavedPaymentMethodRecord(**dict(r)) for r in rows]

    def delete_payment_method(self, customer_id: str, token_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM saved_payment_methods WHERE customer_id = ? AND token_id = ?",
                (customer_id, token_id),
            )
            conn.commit()
            return cur.rowcount > 0

    def get_token_owners(self, token_id: str) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT customer_id FROM saved_payment_methods WHERE token_id = ?",
                (token_id,),
            ).fetchall()
        return [str(r[0]) for r in rows]
