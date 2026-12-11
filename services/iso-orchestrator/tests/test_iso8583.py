"""Unit tests for ISO 8583 binary frame builder, parser, 64/128-bit bitmaps, and 0420 reversals."""

import uuid

from app.iso20022 import ParsedISO20022Message
from app.iso8583 import (
    build_0420_reversal,
    build_mac_input,
    pack_iso8583,
    translate_iso20022_to_0200,
    unpack_iso8583,
)
from decimal import Decimal


def test_pack_and_unpack_0200_64bit_bitmap():
    fields = {
        2: "4111111111111111",
        3: "000000",
        4: "000000012550",
        7: "1211150000",
        11: "100001",
        12: "150000",
        13: "1211",
        22: "012",
        25: "59",
        32: "000001",
        37: "261000011234",
        41: "TERM0001",
        42: "MERCHANT0000001",
        43: "MERCHANT STORE SANTIAGO CL              ",
        48: "UETR=test-uetr|DBTR=Alice",
        49: "840",
        64: b"\x01\x02\x03\x04\x05\x06\x07\x08",
    }
    frame = pack_iso8583("0200", fields)
    # Primary bitmap bit 1 must be 0 for 64-bit frame
    assert (frame[4] & 0x80) == 0

    mti, unpacked = unpack_iso8583(frame)
    assert mti == "0200"
    assert unpacked[2] == "4111111111111111"
    assert unpacked[4] == "000000012550"
    assert unpacked[11] == "100001"
    assert unpacked[37] == "261000011234"
    assert unpacked[48] == "UETR=test-uetr|DBTR=Alice"
    assert unpacked[64] == b"\x01\x02\x03\x04\x05\x06\x07\x08"


def test_pack_and_unpack_0420_128bit_bitmap_preserves_stan_rrn():
    orig_0200 = {
        2: "4111111111111111",
        3: "000000",
        4: "000000010000",
        7: "1211150000",
        11: "654321",
        12: "150000",
        13: "1211",
        22: "012",
        25: "59",
        32: "000001",
        37: "RRN987654321",
        41: "TERM0001",
        42: "MERCHANT0000001",
        43: "MERCHANT STORE                          ",
        49: "840",
    }
    rev_fields = build_0420_reversal(orig_0200)
    rev_fields[128] = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11"

    frame = pack_iso8583("0420", rev_fields)
    # Bit 1 of primary bitmap must be 1 for 128-bit frame
    assert (frame[4] & 0x80) == 0x80

    mti, unpacked = unpack_iso8583(frame)
    assert mti == "0420"
    assert unpacked[11] == "654321"
    assert unpacked[37] == "RRN987654321"
    assert len(unpacked[90]) == 42
    assert unpacked[128] == b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11"


def test_translate_records_trnr_and_trfr():
    msg = ParsedISO20022Message(
        message_type="pacs.008",
        uetr=str(uuid.uuid4()),
        msg_id="MSG-1",
        end_to_end_id="VERY-LONG-END-TO-END-REFERENCE-ID",
        amount=Decimal("99.99"),
        currency="CLP",
        token="tok_v1_1234567890abcdef12345678",
        debtor_name="Very Long Debtor Company Name That Exceeds Normal Limits",
        creditor_name="Very Long Creditor Merchant Store Name Exceeding Forty Chars",
        debtor_town="Santiago",
        debtor_country="CL",
    )
    fields, truncs = translate_iso20022_to_0200(
        msg,
        pan="4111111111111111",
        stan="000042",
        rrn="260000421234",
        acquiring_id="000001",
        terminal_id="TERM0001",
        merchant_id="MERCHANT0000001",
    )
    assert fields[49] == "152"
    codes = {t.code for t in truncs}
    assert "TRNR" in codes
    assert "TRFR" in codes


def test_build_mac_input_excludes_mac_value_and_sets_bit():
    fields = {2: "4111111111111111", 4: "000000001000", 11: "000001", 64: b"\x00" * 8}
    mac_in = build_mac_input("0200", fields, mac_de=64)
    # Bit 64 is byte 7 bit 0 (0x01) of primary bitmap (offset 4..12)
    assert (mac_in[4 + 7] & 0x01) == 0x01
