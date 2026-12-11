"""In-memory runtime state for issuer-simulator control flags and transaction tracking."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class SimulatorState:
    """Mutable state shared between TCP switch (:8583) and HTTP control API (:8003)."""

    delay_ms: int = 0
    mac_verifier_enabled: bool = True
    authorized_transactions: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    reversed_transactions: set[tuple[str, str]] = field(default_factory=set)
