"""Unit tests for binary ISO 8583 codec (MTI, 64/128-bit bitmap, LLVAR/LLLVAR, MAC, redaction)."""

from __future__ import annotations

import pytest

from app.iso8583 import (
    ISO8583Error,
    decode_bitmap,
    decode_frame,
    encode_bitmap,
    encode_frame,
    extract_mac_parts,
    sanitize_fields_for_log,
)


def test_bitmap_64bit_and_128bit_roundtrip() -> None:
    b64 = encode_bitmap([2, 3, 4, 11, 37, 49, 64])
    assert len(b64) == 8
    assert (b64[0] & 0x80) == 0
    active, has_sec, next_off = decode_bitmap(b64)
    assert not has_sec
    assert next_off == 8
    assert active == [2, 3, 4, 11, 37, 49, 64]

    b128 = encode_bitmap([7, 11, 70, 128])
    assert len(b128) == 16
    assert (b128[0] & 0x80) != 0
    active_128, has_sec_128, next_off_128 = decode_bitmap(b128)
    assert has_sec_128
    assert next_off_128 == 16
    assert active_128 == [7, 11, 70, 128]


def test_encode_decode_0200_with_llvar_lllvar_and_mac64() -> None:
    fields: dict[int, str | bytes] = {
        2: "4111111111111111",  # LLVAR (16)
        3: "000000",
        4: "000000010000",
        7: "1211151500",
        11: "000123",
        12: "151500",
        13: "1211",
        22: "012",
        25: "59",
        32: "123456",  # LLVAR (06)
        37: "234512000123",
        41: "TERM0001",
        42: "MERCHANT0000001",
        48: "TRNR:INV-998877",  # LLLVAR (015)
        49: "152",
        64: b"\xaa\xbb\xcc\xdd\x11\x22\x33\x44",
    }
    raw = encode_frame("0200", fields)
    decoded = decode_frame(raw)

    assert decoded.mti == "0200"
    assert not decoded.has_secondary_bitmap
    assert decoded.fields == fields

    msg, mac_input, mac_de, mac_bytes = extract_mac_parts(raw)
    assert msg.mti == "0200"
    assert mac_de == 64
    assert mac_bytes == b"\xaa\xbb\xcc\xdd\x11\x22\x33\x44"
    assert mac_input == raw[:-8]


def test_encode_decode_0420_128bit_with_de90_and_de128() -> None:
    fields: dict[int, str | bytes] = {
        2: "4111111111111111",
        3: "000000",
        4: "000000010000",
        7: "1211151600",
        11: "000123",
        37: "234512000123",
        90: "020000012312111515000000012345600000000000",  # 42 chars
        128: b"\x01\x02\x03\x04\x05\x06\x07\x08",
    }
    raw = encode_frame("0420", fields)
    decoded = decode_frame(raw)

    assert decoded.mti == "0420"
    assert decoded.has_secondary_bitmap
    assert decoded.fields[11] == "000123"
    assert decoded.fields[37] == "234512000123"
    assert decoded.fields[90] == fields[90]
    assert decoded.fields[128] == fields[128]

    _, _, mac_de, mac_bytes = extract_mac_parts(raw)
    assert mac_de == 128
    assert mac_bytes == b"\x01\x02\x03\x04\x05\x06\x07\x08"


def test_invalid_frames_raise_iso8583_error() -> None:
    with pytest.raises(ISO8583Error):
        encode_frame("020A", {3: "000000"})

    with pytest.raises(ISO8583Error):
        encode_frame("0200", {3: "000"})  # fixed length 6

    with pytest.raises(ISO8583Error):
        decode_frame(b"0200\x00\x00")  # truncated bitmap

    # Missing DE 64 MAC
    raw_no_mac = encode_frame("0200", {3: "000000", 11: "000001"})
    with pytest.raises(ISO8583Error):
        extract_mac_parts(raw_no_mac)


def test_sanitize_fields_redacts_pan_track2_and_pin() -> None:
    safe = sanitize_fields_for_log(
        {
            2: "4111111111111111",
            4: "000000005000",
            35: "4111111111111111=28121011234567890",
            52: b"\x12\x34\x56\x78\x90\xab\xcd\xef",
        }
    )
    assert safe[2] == "[REDACTED_PAN]"
    assert safe[35] == "[REDACTED_TRACK2]"
    assert safe[52] == "[REDACTED_PIN]"
    assert safe[4] == "000000005000"
    serialized = str(safe)
    assert "4111111111111111" not in serialized
    assert "28121011234567890" not in serialized
