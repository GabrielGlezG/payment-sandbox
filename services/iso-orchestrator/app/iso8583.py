"""ISO 8583 binary frame builder, parser, and ISO 20022 -> ISO 8583 translator."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
import struct
from typing import Mapping, Optional

from .iso20022 import ParsedISO20022Message, TruncationRecord, truncate_with_marker


@dataclass(frozen=True)
class FieldSpec:
    """Specification for an ISO 8583 Data Element."""

    kind: str  # "fixed", "llvar", "lllvar"
    length: int  # exact length for fixed, max length for variable
    encoding: str  # "n", "an", "ans", "b", "z"


DE_SPECS: dict[int, FieldSpec] = {
    2: FieldSpec("llvar", 19, "n"),
    3: FieldSpec("fixed", 6, "n"),
    4: FieldSpec("fixed", 12, "n"),
    7: FieldSpec("fixed", 10, "n"),
    11: FieldSpec("fixed", 6, "n"),
    12: FieldSpec("fixed", 6, "n"),
    13: FieldSpec("fixed", 4, "n"),
    14: FieldSpec("fixed", 4, "n"),
    18: FieldSpec("fixed", 4, "n"),
    22: FieldSpec("fixed", 3, "n"),
    25: FieldSpec("fixed", 2, "n"),
    32: FieldSpec("llvar", 11, "n"),
    35: FieldSpec("llvar", 37, "z"),
    37: FieldSpec("fixed", 12, "an"),
    38: FieldSpec("fixed", 6, "an"),
    39: FieldSpec("fixed", 2, "an"),
    41: FieldSpec("fixed", 8, "ans"),
    42: FieldSpec("fixed", 15, "ans"),
    43: FieldSpec("fixed", 40, "ans"),
    48: FieldSpec("lllvar", 999, "ans"),
    49: FieldSpec("fixed", 3, "n"),
    52: FieldSpec("fixed", 8, "b"),
    55: FieldSpec("lllvar", 999, "b"),
    64: FieldSpec("fixed", 8, "b"),
    70: FieldSpec("fixed", 3, "n"),
    90: FieldSpec("fixed", 42, "n"),
    128: FieldSpec("fixed", 8, "b"),
}

ISO4217_NUMERIC: dict[str, str] = {
    "USD": "840",
    "CLP": "152",
    "EUR": "978",
    "GBP": "826",
    "MXN": "484",
    "BRL": "986",
    "COP": "170",
    "PEN": "604",
    "ARS": "032",
    "CAD": "124",
    "JPY": "392",
}


class ISO8583Error(ValueError):
    """Raised on malformed ISO 8583 frames or unsupported Data Elements."""


def _encode_bitmap(field_numbers: list[int]) -> bytes:
    use_secondary = any(de > 64 for de in field_numbers)
    total_bits = 128 if use_secondary else 64
    bitmap = bytearray(total_bits // 8)
    if use_secondary:
        bitmap[0] |= 0x80  # Bit 1 active

    for de in field_numbers:
        if de < 2 or de > 128:
            raise ISO8583Error(f"Invalid Data Element number: DE {de}")
        byte_idx = (de - 1) // 8
        bit_offset = 7 - ((de - 1) % 8)
        bitmap[byte_idx] |= 1 << bit_offset
    return bytes(bitmap)


def _decode_bitmap(data: bytes, offset: int = 0) -> tuple[list[int], int]:
    if len(data) < offset + 8:
        raise ISO8583Error("Truncated primary bitmap.")
    primary = data[offset : offset + 8]
    has_secondary = bool(primary[0] & 0x80)
    bitmap_bytes = primary
    consumed = 8
    if has_secondary:
        if len(data) < offset + 16:
            raise ISO8583Error("Bit 1 is set but secondary bitmap is truncated.")
        bitmap_bytes = data[offset : offset + 16]
        consumed = 16

    active: list[int] = []
    for byte_idx, byte_val in enumerate(bitmap_bytes):
        for bit_offset in range(8):
            if byte_val & (1 << (7 - bit_offset)):
                de = byte_idx * 8 + bit_offset + 1
                if de != 1:
                    active.append(de)
    return active, offset + consumed


def _to_bytes(val: str | bytes, spec: FieldSpec, de: int) -> bytes:
    if spec.encoding == "b":
        if isinstance(val, bytes):
            raw = val
        elif isinstance(val, str):
            try:
                raw = bytes.fromhex(val)
            except ValueError:
                raw = val.encode("latin-1")
        else:
            raise ISO8583Error(f"DE {de} must be bytes or hex string.")
        return raw

    if isinstance(val, bytes):
        text = val.decode("ascii")
    else:
        text = str(val)

    if spec.kind == "fixed":
        if spec.encoding == "n":
            text = text.zfill(spec.length)
        else:
            text = text.ljust(spec.length)
        if len(text) > spec.length:
            raise ISO8583Error(f"DE {de} exceeds fixed length {spec.length}: {len(text)}")
    return text.encode("ascii")


def pack_iso8583(mti: str, fields: Mapping[int, str | bytes]) -> bytes:
    """Serialize MTI + Bitmap (64/128-bit) + Data Elements into a binary ISO 8583 frame."""
    if not isinstance(mti, str) or len(mti) != 4 or not mti.isdigit():
        raise ISO8583Error(f"MTI must be 4 numeric digits, got '{mti}'.")

    sorted_des = sorted(fields.keys())
    bitmap = _encode_bitmap(sorted_des)
    chunks = [mti.encode("ascii"), bitmap]

    for de in sorted_des:
        spec = DE_SPECS.get(de)
        if spec is None:
            raise ISO8583Error(f"Unsupported Data Element DE {de}.")
        raw = _to_bytes(fields[de], spec, de)
        if spec.kind == "fixed":
            if len(raw) != spec.length:
                raise ISO8583Error(f"DE {de} must be {spec.length} bytes, got {len(raw)}.")
            chunks.append(raw)
        elif spec.kind == "llvar":
            if len(raw) > spec.length:
                raise ISO8583Error(f"DE {de} LLVAR exceeds max {spec.length}, got {len(raw)}.")
            chunks.append(f"{len(raw):02d}".encode("ascii"))
            chunks.append(raw)
        elif spec.kind == "lllvar":
            if len(raw) > spec.length:
                raise ISO8583Error(f"DE {de} LLLVAR exceeds max {spec.length}, got {len(raw)}.")
            chunks.append(f"{len(raw):03d}".encode("ascii"))
            chunks.append(raw)

    return b"".join(chunks)


def unpack_iso8583(frame: bytes) -> tuple[str, dict[int, str | bytes]]:
    """Parse a binary ISO 8583 frame into (MTI, {DE: value})."""
    if len(frame) < 12:
        raise ISO8583Error("ISO 8583 frame too short.")

    mti = frame[:4].decode("ascii", errors="strict")
    if not mti.isdigit():
        raise ISO8583Error(f"Invalid MTI '{mti}'.")

    active_des, offset = _decode_bitmap(frame, 4)
    parsed: dict[int, str | bytes] = {}

    for de in active_des:
        spec = DE_SPECS.get(de)
        if spec is None:
            raise ISO8583Error(f"Unsupported Data Element DE {de} in incoming frame.")
        if spec.kind == "fixed":
            end = offset + spec.length
            if len(frame) < end:
                raise ISO8583Error(f"Truncated fixed DE {de}.")
            raw = frame[offset:end]
            offset = end
        elif spec.kind == "llvar":
            if len(frame) < offset + 2:
                raise ISO8583Error(f"Truncated LLVAR length prefix for DE {de}.")
            length = int(frame[offset : offset + 2].decode("ascii"))
            offset += 2
            end = offset + length
            if len(frame) < end:
                raise ISO8583Error(f"Truncated LLVAR value for DE {de}.")
            raw = frame[offset:end]
            offset = end
        else:  # lllvar
            if len(frame) < offset + 3:
                raise ISO8583Error(f"Truncated LLLVAR length prefix for DE {de}.")
            length = int(frame[offset : offset + 3].decode("ascii"))
            offset += 3
            end = offset + length
            if len(frame) < end:
                raise ISO8583Error(f"Truncated LLLVAR value for DE {de}.")
            raw = frame[offset:end]
            offset = end

        parsed[de] = raw if spec.encoding == "b" else raw.decode("ascii")

    return mti, parsed


def wrap_tcp_frame(iso_frame: bytes) -> bytes:
    """Prefix ISO 8583 binary frame with 2-byte big-endian length header."""
    return struct.pack("!H", len(iso_frame)) + iso_frame


def build_mac_input(mti: str, fields: Mapping[int, str | bytes], mac_de: int = 64) -> bytes:
    """Build deterministic frame bytes (with mac_de bit set, excluding MAC value) for HSM signing."""
    if mac_de not in (64, 128):
        raise ISO8583Error("MAC Data Element must be 64 or 128.")
    fields_without_mac = {k: v for k, v in fields.items() if k not in (64, 128)}
    bitmap = _encode_bitmap(sorted([*fields_without_mac.keys(), mac_de]))
    chunks = [mti.encode("ascii"), bitmap]
    for de in sorted(fields_without_mac.keys()):
        spec = DE_SPECS[de]
        raw = _to_bytes(fields_without_mac[de], spec, de)
        if spec.kind == "fixed":
            chunks.append(raw)
        elif spec.kind == "llvar":
            chunks.append(f"{len(raw):02d}".encode("ascii") + raw)
        else:
            chunks.append(f"{len(raw):03d}".encode("ascii") + raw)
    return b"".join(chunks)


def currency_to_numeric(ccy: str) -> str:
    """Convert ISO 4217 alpha-3 currency code to 3-digit numeric code."""
    return ISO4217_NUMERIC.get(ccy.upper(), "840")


def translate_iso20022_to_0200(
    msg: ParsedISO20022Message,
    *,
    pan: str,
    stan: str,
    rrn: str,
    acquiring_id: str,
    terminal_id: str,
    merchant_id: str,
    now: Optional[datetime] = None,
) -> tuple[dict[int, str | bytes], list[TruncationRecord]]:
    """Translate a validated ISO 20022 message into ISO 8583 0200 Data Elements with TRNR/TRFR."""
    ts = now or datetime.now(timezone.utc)
    cents = int((msg.amount * 100).quantize(Decimal("1")))
    truncations: list[TruncationRecord] = []

    # DE 43: Card Acceptor Name/Location (40 chars) -> TRNR if truncated
    raw_name_loc = f"{msg.creditor_name} {msg.debtor_town} {msg.debtor_country}".strip()
    de43_val, rec43 = truncate_with_marker(raw_name_loc, 40, "TRNR", "Cdtr.Nm+PstlAdr", "DE43")
    if rec43:
        truncations.append(rec43)

    # DE 42: Card Acceptor ID (15 chars) -> TRFR if truncated
    de42_val, rec42 = truncate_with_marker(merchant_id, 15, "TRFR", "MerchantId", "DE42")
    if rec42:
        truncations.append(rec42)

    # DE 37: RRN (12 chars) -> TRFR if end_to_end_id was longer and used as reference
    if len(msg.end_to_end_id) > 12:
        _, rec37 = truncate_with_marker(msg.end_to_end_id, 12, "TRFR", "EndToEndId", "DE37")
        if rec37:
            truncations.append(rec37)

    # DE 48: Additional Data (LLLVAR, max 999) with remittance/debtor info -> TRNR if truncated
    addl_parts = [f"UETR={msg.uetr}", f"DBTR={msg.debtor_name}"]
    if msg.remittance_info:
        addl_parts.append(f"RMT={msg.remittance_info}")
    raw_de48 = "|".join(addl_parts)
    de48_val, rec48 = truncate_with_marker(raw_de48, 256, "TRNR", "Dbtr.Nm+RmtInf", "DE48")
    if rec48:
        truncations.append(rec48)

    fields: dict[int, str | bytes] = {
        2: pan,
        3: "000000",
        4: f"{cents:012d}",
        7: ts.strftime("%m%d%H%M%S"),
        11: stan.zfill(6)[-6:],
        12: ts.strftime("%H%M%S"),
        13: ts.strftime("%m%d"),
        22: "012",
        25: "59",
        32: acquiring_id[:11],
        37: rrn.ljust(12)[:12],
        41: terminal_id.ljust(8)[:8],
        42: de42_val.ljust(15)[:15],
        43: de43_val.ljust(40)[:40],
        48: de48_val,
        49: currency_to_numeric(msg.currency),
    }
    msg.truncations.extend(truncations)
    return fields, truncations


def build_0420_reversal(
    original_0200_fields: Mapping[int, str | bytes],
    *,
    original_mti: str = "0200",
    now: Optional[datetime] = None,
) -> dict[int, str | bytes]:
    """Build ISO 8583 0420 reversal preserving exact DE 11 (STAN) and DE 37 (RRN)."""
    ts = now or datetime.now(timezone.utc)
    stan = str(original_0200_fields[11]).zfill(6)[-6:]
    rrn = str(original_0200_fields[37]).ljust(12)[:12]
    de7_orig = str(original_0200_fields.get(7, ts.strftime("%m%d%H%M%S"))).zfill(10)[-10:]
    acq = str(original_0200_fields.get(32, "000001")).zfill(11)[-11:]
    fwd = "00000000000"
    de90 = f"{original_mti}{stan}{de7_orig}{acq}{fwd}"

    reversal_fields: dict[int, str | bytes] = {
        k: v
        for k, v in original_0200_fields.items()
        if k in {2, 3, 4, 7, 11, 12, 13, 22, 25, 32, 37, 41, 42, 43, 49}
    }
    reversal_fields[11] = stan
    reversal_fields[37] = rrn
    reversal_fields[90] = de90
    return reversal_fields
