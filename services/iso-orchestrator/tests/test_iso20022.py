"""Unit tests for ISO 20022 validation, CBPR+ enforcement, XSD loading, and TRNR/TRFR truncation."""

import uuid
import pytest

from app.iso20022 import (
    ISO20022ValidationError,
    build_camt053_xml,
    build_camt054_xml,
    build_pacs002_xml,
    truncate_with_marker,
    validate_and_parse_iso20022,
)


def make_pacs008_xml(
    *,
    uetr: str | None = None,
    town: str | None = "Santiago",
    ctry: str | None = "CL",
    include_apphdr: bool = True,
    debtor_name: str = "Alice Corp",
    end_to_end_id: str = "E2E-12345",
) -> bytes:
    uetr_el = f"<UETR>{uetr}</UETR>" if uetr is not None else ""
    town_el = f"<TwnNm>{town}</TwnNm>" if town is not None else ""
    ctry_el = f"<Ctry>{ctry}</Ctry>" if ctry is not None else ""
    apphdr = (
        """
        <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02">
          <Fr><FIId><FinInstnId><BICFI>MRCHUS33XXX</BICFI></FinInstnId></FIId></Fr>
          <To><FIId><FinInstnId><BICFI>ORCHUS33XXX</BICFI></FinInstnId></FIId></To>
          <BizMsgIdr>BIZ-001</BizMsgIdr>
          <MsgDefIdr>pacs.008.001.08</MsgDefIdr>
          <CreDt>2026-12-11T15:00:00Z</CreDt>
        </AppHdr>
        """
        if include_apphdr
        else ""
    )
    return f"""<?xml version="1.0" encoding="UTF-8"?>
    <Envelope>
      {apphdr}
      <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08">
        <FIToFICstmrCdtTrf>
          <GrpHdr><MsgId>MSG-001</MsgId><CreDtTm>2026-12-11T15:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs></GrpHdr>
          <CdtTrfTxInf>
            <PmtId>
              <EndToEndId>{end_to_end_id}</EndToEndId>
              {uetr_el}
            </PmtId>
            <IntrBkSttlmAmt Ccy="USD">125.50</IntrBkSttlmAmt>
            <Dbtr>
              <Nm>{debtor_name}</Nm>
              <PstlAdr>{town_el}{ctry_el}</PstlAdr>
            </Dbtr>
            <DbtrAcct><Id><Othr><Id>tok_v1_9f8a7b6c5d4e3f2a1b0c9d8e</Id></Othr></Id></DbtrAcct>
            <Cdtr><Nm>Merchant Store</Nm><PstlAdr><TwnNm>New York</TwnNm><Ctry>US</Ctry></PstlAdr></Cdtr>
          </CdtTrfTxInf>
        </FIToFICstmrCdtTrf>
      </Document>
    </Envelope>""".encode("utf-8")


def test_valid_pacs008_parses_successfully():
    uetr = str(uuid.uuid4())
    parsed = validate_and_parse_iso20022(make_pacs008_xml(uetr=uetr), "pacs.008")
    assert parsed.uetr == uetr
    assert str(parsed.amount) == "125.50"
    assert parsed.currency == "USD"
    assert parsed.token == "tok_v1_9f8a7b6c5d4e3f2a1b0c9d8e"
    assert parsed.debtor_town == "Santiago"
    assert parsed.debtor_country == "CL"


def test_rejects_missing_apphdr():
    with pytest.raises(ISO20022ValidationError, match="AppHdr"):
        validate_and_parse_iso20022(
            make_pacs008_xml(uetr=str(uuid.uuid4()), include_apphdr=False),
            "pacs.008",
        )


def test_rejects_missing_uetr():
    with pytest.raises(ISO20022ValidationError, match="UETR"):
        validate_and_parse_iso20022(make_pacs008_xml(uetr=None), "pacs.008")


def test_rejects_non_v4_uetr():
    uuid_v1 = str(uuid.uuid1())
    with pytest.raises(ISO20022ValidationError, match="UUID v4"):
        validate_and_parse_iso20022(make_pacs008_xml(uetr=uuid_v1), "pacs.008")


def test_rejects_missing_town_or_country():
    uetr = str(uuid.uuid4())
    with pytest.raises(ISO20022ValidationError, match="TwnNm"):
        validate_and_parse_iso20022(make_pacs008_xml(uetr=uetr, town=None), "pacs.008")
    with pytest.raises(ISO20022ValidationError, match="Ctry"):
        validate_and_parse_iso20022(make_pacs008_xml(uetr=uetr, ctry=None), "pacs.008")


def test_xsd_validation_when_xsd_present(tmp_path):
    # Create a minimal XSD for head.001 that rejects invalid element structure
    xsd_content = """<?xml version="1.0" encoding="UTF-8"?>
    <xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
               targetNamespace="urn:iso:std:iso:20022:tech:xsd:head.001.001.02"
               elementFormDefault="qualified">
      <xs:element name="AppHdr">
        <xs:complexType>
          <xs:sequence>
            <xs:element name="OnlyThisElement" type="xs:string"/>
          </xs:sequence>
        </xs:complexType>
      </xs:element>
    </xs:schema>"""
    (tmp_path / "head.001.001.02.xsd").write_text(xsd_content, encoding="utf-8")

    with pytest.raises(ISO20022ValidationError, match="XSD validation failed"):
        validate_and_parse_iso20022(
            make_pacs008_xml(uetr=str(uuid.uuid4())),
            "pacs.008",
            xsd_dir=str(tmp_path),
        )


def test_truncation_markers_trnr_and_trfr():
    val1, rec1 = truncate_with_marker("A" * 60, 40, "TRNR", "Cdtr.Nm", "DE43")
    assert len(val1) == 40
    assert rec1 is not None and rec1.code == "TRNR"
    assert rec1.original_length == 60

    val2, rec2 = truncate_with_marker("REF-123456789012345", 12, "TRFR", "EndToEndId", "DE37")
    assert len(val2) == 12
    assert rec2 is not None and rec2.code == "TRFR"


def test_builders_preserve_uetr():
    uetr = str(uuid.uuid4())
    pacs002 = build_pacs002_xml(
        uetr=uetr,
        msg_id="MSG-1",
        end_to_end_id="E2E-1",
        tx_status="ACSC",
        de39="00",
        stan="100001",
        rrn="261234567890",
    )
    assert f"<OrgnlUETR>{uetr}</OrgnlUETR>" in pacs002

    camt054 = build_camt054_xml(
        uetr=uetr,
        amount=__import__("decimal").Decimal("50.00"),
        currency="USD",
        tx_status="ACSC",
        stan="100001",
        rrn="261234567890",
    )
    assert f"<UETR>{uetr}</UETR>" in camt054

    camt053 = build_camt053_xml(
        [
            {
                "uetr": uetr,
                "amount": "50.00",
                "currency": "USD",
                "tx_status": "ACSC",
                "stan": "100001",
                "rrn": "261234567890",
            }
        ]
    )
    assert f"<UETR>{uetr}</UETR>" in camt053
