"""Pydantic models and PCI Out-of-Scope guards for merchant-app."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

TOKEN_RE = re.compile(r"^tok_v1_[0-9a-fA-F]{24}$")
PAN_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
FORBIDDEN_CHD_KEYS = {"pan", "card_number", "cvv", "cvc", "pin", "pin_block", "track1", "track2"}


def luhn_check(digits: str) -> bool:
    """Validate a numeric sequence using Luhn to block accidental PAN submission."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(digits[::-1]):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def contains_prohibited_chd(payload: Any) -> str | None:
    """Return reason string if payload contains prohibited CHD/SAD keys or Luhn PAN."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key.lower() in FORBIDDEN_CHD_KEYS:
                return f"forbidden_field:{key.lower()}"
            nested = contains_prohibited_chd(value)
            if nested:
                return nested
    elif isinstance(payload, list):
        for item in payload:
            nested = contains_prohibited_chd(item)
            if nested:
                return nested
    elif isinstance(payload, str):
        for raw in PAN_CANDIDATE_RE.findall(payload):
            digits = re.sub(r"[ -]", "", raw)
            if luhn_check(digits):
                return "luhn_pan_detected"
    return None


class CheckoutRequest(BaseModel):
    """Token-only checkout request (Out-of-Scope)."""

    model_config = ConfigDict(extra="allow")

    token: str = Field(..., pattern=r"^tok_v1_[0-9a-fA-F]{24}$")
    last4: str = Field(..., pattern=r"^\d{4}$")
    exp_month: int = Field(default=12, ge=1, le=12)
    exp_year: int = Field(default=2030, ge=2025, le=2045)
    amount: float = Field(..., gt=0)
    currency: str = Field(default="USD", min_length=3, max_length=3)
    merchant_name: str = Field(default="Comercio Sandbox", min_length=1, max_length=70)
    town_name: str = Field(default="Santiago", min_length=1, max_length=35)
    country: str = Field(default="CL", min_length=2, max_length=2)
    customer_id: str | None = Field(default=None, max_length=64)
    token_type: str = Field(default="single_use", pattern=r"^(single_use|multi_use)$")
    save_card: bool = False
    brand: str = Field(default="TARJETA", max_length=24)
    metadata: dict[str, Any] = Field(default_factory=dict)


class SavedPaymentMethodIn(BaseModel):
    """Non-sensitive card-on-file metadata (no PAN, no CVV)."""

    token_id: str = Field(..., pattern=r"^tok_v1_[0-9a-fA-F]{24}$")
    brand: str = Field(default="TARJETA", min_length=1, max_length=24)
    last4: str = Field(..., pattern=r"^\d{4}$")
    exp_month: int = Field(..., ge=1, le=12)
    exp_year: int = Field(..., ge=2025, le=2045)


class SavedPaymentMethodRecord(BaseModel):
    """Persisted saved card record belonging to a customer_id."""

    id: int | None = None
    customer_id: str
    token_id: str
    brand: str
    last4: str
    exp_month: int
    exp_year: int
    created_at_utc: str


class OrderRecord(BaseModel):
    """Persisted commercial order containing strictly token and last4."""

    order_id: str
    token: str
    last4: str
    exp_month: int
    exp_year: int
    amount: float
    currency: str
    uetr: str
    status: str
    customer_id: str | None = None
    token_type: str = "single_use"
    created_at_utc: str
