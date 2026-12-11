"""Security primitives: Luhn check, log redaction, PBKDF2 password check, and RFC 6238 TOTP."""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import re
import struct
import time
from typing import Optional


_PAN_CANDIDATE_RE = re.compile(r"\b\d{13,19}\b")


def validate_luhn(pan: str) -> bool:
    """Validate card PAN digits (13-19 digits) using the Luhn mod-10 algorithm."""
    if not pan or not pan.isdigit() or not (13 <= len(pan) <= 19):
        return False

    total = 0
    reverse_digits = pan[::-1]
    for idx, ch in enumerate(reverse_digits):
        digit = int(ch)
        if idx % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def redact_pans(text: str) -> str:
    """Mask any Luhn-valid 13-19 digit sequence in a string."""
    def _replace(match: re.Match[str]) -> str:
        candidate = match.group(0)
        if validate_luhn(candidate):
            return f"{'*' * (len(candidate) - 4)}{candidate[-4:]}"
        return candidate

    return _PAN_CANDIDATE_RE.sub(_replace, text)


class PanRedactingFilter(logging.Filter):
    """Logging filter that prevents accidental PAN leakage in log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_pans(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_pans(a) if isinstance(a, str) else a for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: redact_pans(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        return True


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify admin password (enforcing >= 12 chars) against PBKDF2-SHA256 hash."""
    if not password or len(password) < 12:
        return False
    try:
        salt_hex, expected_hex = stored_hash.split(":", 1)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hex)
    except ValueError:
        return False

    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return hmac.compare_digest(actual, expected)


def generate_totp(secret_b32: str, for_time: Optional[int] = None, step: int = 30, digits: int = 6) -> str:
    """Generate an RFC 6238 TOTP code from a Base32 secret."""
    normalized = secret_b32.strip().upper()
    padding = "=" * ((8 - len(normalized) % 8) % 8)
    key = base64.b32decode(normalized + padding, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def verify_totp(secret_b32: str, code: str, window: int = 1, step: int = 30) -> bool:
    """Verify a 6-digit RFC 6238 TOTP code within +/- window steps."""
    if not code or not code.isdigit() or len(code) != 6:
        return False
    now = int(time.time())
    for offset in range(-window, window + 1):
        expected = generate_totp(secret_b32, for_time=now + offset * step, step=step)
        if hmac.compare_digest(code, expected):
            return True
    return False
