"""In-memory transaction ledger for camt.053 reconciliation and pacs.004 returns (zero CHD/SAD)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
import threading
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
    """Thread-safe ledger for camt.053 statements and UETR/STAN/RRN lookup."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: list[LedgerEntry] = []
        self._by_uetr: dict[str, LedgerEntry] = {}

    def record(self, entry: LedgerEntry) -> None:
        with self._lock:
            self._entries.append(entry)
            self._by_uetr[entry.uetr] = entry

    def get_by_uetr(self, uetr: str) -> Optional[LedgerEntry]:
        with self._lock:
            return self._by_uetr.get(uetr)

    def list_entries(self) -> list[dict]:
        with self._lock:
            return [e.to_dict() for e in self._entries]

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._by_uetr.clear()
