"""Binary ISO 8583 codec (MTI, 64/128-bit Bitmap, fixed, LLVAR, LLLVAR, MAC helpers)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class ISO8583Error(ValueError):
    """Raised when an ISO 8583 frame is malformed or violates spec rules."""


class LengthType(str, Enum):
    FIXED = "FIXED"
    LLVAR = "LLVAR"
    LLLVAR = "LLLVAR"


class FieldFormat(str, Enum):
    NUMERIC = "n"
    ALPHA_NUM = "an"
    ALPHA_NUM_SPECIAL = "ans"
    TRACK2 = "z"
    BINARY = "b"


@dataclass(frozen=True)
class FieldSpec:
    de: int
    name: str
    fmt: FieldFormat
    length_type: LengthType
    max_len: int


# Data Element specifications aligned with .agents/skills/iso8583-frame-builder/references/de-table.md
DE_SPECS: dict[int, FieldSpec] = {
    2: FieldSpec(2, "Primary Account Number (PAN)", FieldFormat.NUMERIC, LengthType.LLVAR, 19),
    3: FieldSpec(3, "Processing Code", FieldFormat.NUMERIC, LengthType.FIXED, 6),
    4: FieldSpec(4, "Amount, Transaction", FieldFormat.NUMERIC, LengthType.FIXED, 12),
    7: FieldSpec(7, "Transmission Date & Time", FieldFormat.NUMERIC, LengthType.FIXED, 10),
    11: FieldSpec(11, "Systems Trace Audit Number (STAN)", FieldFormat.NUMERIC, LengthType.FIXED, 6),
    12: FieldSpec(12, "Time, Local Transaction", FieldFormat.NUMERIC, LengthType.FIXED, 6),
    13: FieldSpec(13, "Date, Local Transaction", FieldFormat.NUMERIC, LengthType.FIXED, 4),
    14: FieldSpec(14, "Date, Expiration", FieldFormat.NUMERIC, LengthType.FIXED, 4),
    18: FieldSpec(18, "Merchant Type (MCC)", FieldFormat.NUMERIC, LengthType.FIXED, 4),
    22: FieldSpec(22, "POS Entry Mode", FieldFormat.NUMERIC, LengthType.FIXED, 3),
    25: FieldSpec(25, "POS Condition Code", FieldFormat.NUMERIC, LengthType.FIXED, 2),
    32: FieldSpec(32, "Acquiring Institution ID", FieldFormat.NUMERIC, LengthType.LLVAR, 11),
    35: FieldSpec(35, "Track 2 Data", FieldFormat.TRACK2, LengthType.LLVAR, 37),
    37: FieldSpec(37, "Retrieval Reference Number (RRN)", FieldFormat.ALPHA_NUM, LengthType.FIXED, 12),
    38: FieldSpec(38, "Authorization ID Response", FieldFormat.ALPHA_NUM, LengthType.FIXED, 6),
    39: FieldSpec(39, "Response Code", FieldFormat.ALPHA_NUM, LengthType.FIXED, 2),
    41: FieldSpec(41, "Card Acceptor Terminal ID", FieldFormat.ALPHA_NUM_SPECIAL, LengthType.FIXED, 8),
    42: FieldSpec(42, "Card Acceptor ID Code", FieldFormat.ALPHA_NUM_SPECIAL, LengthType.FIXED, 15),
    43: FieldSpec(43, "Card Acceptor Name/Location", FieldFormat.ALPHA_NUM_SPECIAL, LengthType.FIXED, 40),
    48: FieldSpec(48, "Additional Data", FieldFormat.ALPHA_NUM_SPECIAL, LengthType.LLLVAR, 999),
    49: FieldSpec(49, "Currency Code, Transaction", FieldFormat.NUMERIC, LengthType.FIXED, 3),
    52: FieldSpec(52, "PIN Data", FieldFormat.BINARY, LengthType.FIXED, 8),
    55: FieldSpec(55, "ICC / EMV System Data", FieldFormat.BINARY, LengthType.LLLVAR, 999),
    64: FieldSpec(64, "Message Authentication Code (MAC)", FieldFormat.BINARY, LengthType.FIXED, 8),
    70: FieldSpec(70, "Network Management Info Code", FieldFormat.NUMERIC, LengthType.FIXED, 3),
    90: FieldSpec(90, "Original Data Elements", FieldFormat.NUMERIC, LengthType.FIXED, 42),
    128: FieldSpec(128, "Message Authentication Code (MAC)", FieldFormat.BINARY, LengthType.FIXED, 8),
}

SENSITIVE_REDACTIONS: dict[int, str] = {
    2: "[REDACTED_PAN]",
    35: "[REDACTED_TRACK2]",
    52: "[REDACTED_PIN]",
}

SUPPORTED_REQUEST_MTIS = {"0800", "0200", "0420"}
SUPPORTED_RESPONSE_MTIS = {"0810", "0210", "0430"}


@dataclass(frozen=True)
class ISO8583Message:
    """Decoded ISO 8583 message."""

    mti: str
    fields: dict[int, str | bytes]
    has_secondary_bitmap: bool


def encode_bitmap(active_fields: list[int]) -> bytes:
    """Encode active Data Elements (2..128) into an 8-byte or 16-byte binary bitmap."""
    if not active_fields:
        raise ISO8583Error("At least one Data Element is required to build a bitmap.")

    invalid = [de for de in active_fields if de < 2 or de > 128]
    if invalid:
        raise ISO8583Error(f"Data Elements out of range [2..128]: {invalid}")

    needs_secondary = any(de > 64 for de in active_fields)
    total_bits = 128 if needs_secondary else 64
    buf = bytearray(total_bits // 8)

    if needs_secondary:
        buf[0] |= 0x80  # Bit 1 indicates secondary bitmap presence

    for de in active_fields:
        bit_index = de - 1
        buf[bit_index // 8] |= 1 << (7 - (bit_index % 8))

    return bytes(buf)


def decode_bitmap(raw: bytes, offset: int = 0) -> tuple[list[int], bool, int]:
    """Decode an 8-byte or 16-byte binary bitmap starting at offset."""
    if len(raw) - offset < 8:
        raise ISO8583Error("Frame too short for primary 64-bit bitmap.")

    primary = raw[offset : offset + 8]
    has_secondary = (primary[0] & 0x80) != 0

    if has_secondary:
        if len(raw) - offset < 16:
            raise ISO8583Error("Primary bitmap bit 1 is set, but secondary bitmap is missing.")
        bitmap_bytes = raw[offset : offset + 16]
        next_offset = offset + 16
    else:
        bitmap_bytes = primary
        next_offset = offset + 8

    active: list[int] = []
    for byte_idx, byte_val in enumerate(bitmap_bytes):
        for bit_in_byte in range(8):
            if byte_val & (1 << (7 - bit_in_byte)):
                de = byte_idx * 8 + bit_in_byte + 1
                if de != 1:
                    active.append(de)

    return active, has_secondary, next_offset


def _coerce_field_bytes(spec: FieldSpec, value: str | bytes) -> bytes:
    """Convert a field value to wire bytes according to its FieldSpec."""
    if spec.fmt == FieldFormat.BINARY:
        if isinstance(value, bytes):
            raw = value
        elif isinstance(value, str):
            try:
                raw = bytes.fromhex(value)
            except ValueError as exc:
                raise ISO8583Error(f"DE {spec.de} binary value must be bytes or valid hex.") from exc
        else:
            raise ISO8583Error(f"DE {spec.de} expects bytes or hex str.")
    else:
        if isinstance(value, bytes):
            raw = value
        elif isinstance(value, str):
            raw = value.encode("ascii")
        else:
            raise ISO8583Error(f"DE {spec.de} expects str or bytes.")

    if spec.length_type == LengthType.FIXED:
        if len(raw) != spec.max_len:
            raise ISO8583Error(
                f"DE {spec.de} fixed length mismatch: expected {spec.max_len} bytes, got {len(raw)}."
            )
        return raw

    if len(raw) > spec.max_len:
        raise ISO8583Error(
            f"DE {spec.de} exceeds max length {spec.max_len}: got {len(raw)}."
        )

    prefix_digits = 2 if spec.length_type == LengthType.LLVAR else 3
    prefix = f"{len(raw):0{prefix_digits}d}".encode("ascii")
    return prefix + raw


def encode_frame(mti: str, fields: dict[int, str | bytes]) -> bytes:
    """Serialize MTI, 64/128-bit binary bitmap, and Data Elements into an ISO 8583 frame."""
    if len(mti) != 4 or not mti.isdigit():
        raise ISO8583Error(f"Invalid MTI '{mti}': must be 4 numeric digits.")

    sorted_des = sorted(fields.keys())
    for de in sorted_des:
        if de not in DE_SPECS:
            raise ISO8583Error(f"Unsupported Data Element: DE {de}")

    bitmap = encode_bitmap(sorted_des)
    parts = [mti.encode("ascii"), bitmap]
    for de in sorted_des:
        parts.append(_coerce_field_bytes(DE_SPECS[de], fields[de]))

    return b"".join(parts)


def decode_frame(raw: bytes) -> ISO8583Message:
    """Deserialize an ISO 8583 binary frame into MTI and Data Elements."""
    if len(raw) < 12:
        raise ISO8583Error(f"Frame too short ({len(raw)} bytes).")

    mti_bytes = raw[:4]
    try:
        mti = mti_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ISO8583Error("MTI is not valid ASCII.") from exc

    if len(mti) != 4 or not mti.isdigit():
        raise ISO8583Error(f"Invalid MTI '{mti}': must be 4 numeric digits.")

    active_des, has_secondary, offset = decode_bitmap(raw, offset=4)
    fields: dict[int, str | bytes] = {}

    for de in active_des:
        spec = DE_SPECS.get(de)
        if spec is None:
            raise ISO8583Error(f"Unsupported Data Element in bitmap: DE {de}")

        if spec.length_type == LengthType.FIXED:
            field_len = spec.max_len
        else:
            prefix_digits = 2 if spec.length_type == LengthType.LLVAR else 3
            if offset + prefix_digits > len(raw):
                raise ISO8583Error(f"Truncated length prefix for DE {de}.")
            len_str = raw[offset : offset + prefix_digits].decode("ascii", errors="strict")
            if not len_str.isdigit():
                raise ISO8583Error(f"Non-numeric length prefix '{len_str}' for DE {de}.")
            field_len = int(len_str)
            if field_len > spec.max_len:
                raise ISO8583Error(f"DE {de} length {field_len} exceeds max {spec.max_len}.")
            offset += prefix_digits

        if offset + field_len > len(raw):
            raise ISO8583Error(
                f"Truncated payload for DE {de}: need {field_len} bytes, have {len(raw) - offset}."
            )

        payload = raw[offset : offset + field_len]
        offset += field_len

        if spec.fmt == FieldFormat.BINARY:
            fields[de] = payload
        else:
            try:
                fields[de] = payload.decode("ascii")
            except UnicodeDecodeError as exc:
                raise ISO8583Error(f"DE {de} contains non-ASCII bytes.") from exc

    if offset != len(raw):
        raise ISO8583Error(f"Trailing {len(raw) - offset} unparsed bytes in ISO 8583 frame.")

    return ISO8583Message(mti=mti, fields=fields, has_secondary_bitmap=has_secondary)


def extract_mac_parts(raw: bytes) -> tuple[ISO8583Message, bytes, int, bytes]:
    """Decode frame and extract (message, mac_input_bytes, mac_de, mac_bytes).

    Enforces DE 64 for 64-bit bitmaps and DE 128 for 128-bit bitmaps.
    """
    msg = decode_frame(raw)
    expected_mac_de = 128 if msg.has_secondary_bitmap else 64
    if expected_mac_de not in msg.fields:
        raise ISO8583Error(
            f"Missing mandatory MAC field DE {expected_mac_de} for "
            f"{'128-bit' if msg.has_secondary_bitmap else '64-bit'} message."
        )

    mac_val = msg.fields[expected_mac_de]
    if not isinstance(mac_val, bytes) or len(mac_val) != 8:
        raise ISO8583Error(f"DE {expected_mac_de} must be exactly 8 bytes.")

    # MAC field (DE 64 or DE 128) is always the final 8 bytes of the serialized frame.
    if raw[-8:] != mac_val:
        raise ISO8583Error(f"DE {expected_mac_de} is not aligned at end of frame.")

    return msg, raw[:-8], expected_mac_de, mac_val


def sanitize_fields_for_log(fields: dict[int, str | bytes]) -> dict[int, str]:
    """Return a log-safe representation of ISO 8583 fields with PAN/Track2/PIN redacted."""
    safe: dict[int, str] = {}
    for de, val in fields.items():
        if de in SENSITIVE_REDACTIONS:
            safe[de] = SENSITIVE_REDACTIONS[de]
        elif isinstance(val, bytes):
            safe[de] = f"<bytes:{len(val)}>"
        else:
            safe[de] = val
    return safe
