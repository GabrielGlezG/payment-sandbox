"""API tests for FastAPI endpoints (pain.001, pacs.008, pacs.004, camt.053) and timeout reversal."""

import logging
import uuid
from fastapi.testclient import TestClient

from app.clients import IssuerTimeoutError
from app.iso8583 import pack_iso8583, unpack_iso8583
from app.main import (
    app,
    get_issuer_client,
    get_ledger,
    get_siem_client,
    get_token_vault,
)
from app.ledger import TransactionLedger


TEST_PAN = "4532015112830366"


class FakeTokenVault:
    def __init__(self):
        self.detokenize_calls = 0

    async def detokenize(self, token: str) -> str:
        self.detokenize_calls += 1
        return TEST_PAN

    async def sign_mac(self, payload: bytes) -> bytes:
        return b"\x11\x22\x33\x44\x55\x66\x77\x88"

    async def verify_mac(self, payload: bytes, mac: bytes) -> bool:
        return mac == b"\x11\x22\x33\x44\x55\x66\x77\x88"


class FakeIssuer:
    def __init__(self, timeout_on_0200: bool = False):
        self.timeout_on_0200 = timeout_on_0200
        self.sent_frames: list[tuple[str, dict]] = []

    async def send_frame(self, iso_frame: bytes, timeout=None) -> bytes:
        mti, fields = unpack_iso8583(iso_frame)
        self.sent_frames.append((mti, fields))
        if mti == "0200":
            if self.timeout_on_0200:
                raise IssuerTimeoutError("Simulated issuer timeout")
            resp_fields = {
                3: fields[3],
                4: fields[4],
                11: fields[11],
                37: fields[37],
                38: "AUTH01",
                39: "00",
                64: b"\x11\x22\x33\x44\x55\x66\x77\x88",
            }
            return pack_iso8583("0210", resp_fields)
        if mti == "0420":
            resp_fields = {
                11: fields[11],
                37: fields[37],
                39: "00",
                128: b"\x11\x22\x33\x44\x55\x66\x77\x88",
            }
            return pack_iso8583("0430", resp_fields)
        raise AssertionError(f"Unexpected MTI {mti}")


class FakeSiem:
    def __init__(self):
        self.events = []

    async def emit_event(self, event_type: str, severity: str, uetr: str, details: dict) -> None:
        self.events.append({"event_type": event_type, "severity": severity, "uetr": uetr, "details": details})


def _sample_pacs008(uetr: str, creditor_name: str = "Merchant Store") -> str:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
    <Envelope>
      <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02">
        <Fr><FIId><FinInstnId><BICFI>MRCHUS33XXX</BICFI></FinInstnId></FIId></Fr>
        <To><FIId><FinInstnId><BICFI>ORCHUS33XXX</BICFI></FinInstnId></FIId></To>
        <BizMsgIdr>BIZ-100</BizMsgIdr>
        <MsgDefIdr>pacs.008.001.08</MsgDefIdr>
        <CreDt>2026-12-11T15:00:00Z</CreDt>
      </AppHdr>
      <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08">
        <FIToFICstmrCdtTrf>
          <GrpHdr><MsgId>MSG-100</MsgId><CreDtTm>2026-12-11T15:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs></GrpHdr>
          <CdtTrfTxInf>
            <PmtId>
              <EndToEndId>E2E-VERY-LONG-IDENTIFIER-999999</EndToEndId>
              <UETR>{uetr}</UETR>
            </PmtId>
            <IntrBkSttlmAmt Ccy="USD">42.00</IntrBkSttlmAmt>
            <Dbtr><Nm>Alice</Nm><PstlAdr><TwnNm>Santiago</TwnNm><Ctry>CL</Ctry></PstlAdr></Dbtr>
            <DbtrAcct><Id><Othr><Id>tok_v1_9f8a7b6c5d4e3f2a1b0c9d8e</Id></Othr></Id></DbtrAcct>
            <Cdtr><Nm>{creditor_name}</Nm><PstlAdr><TwnNm>Miami</TwnNm><Ctry>US</Ctry></PstlAdr></Cdtr>
          </CdtTrfTxInf>
        </FIToFICstmrCdtTrf>
      </Document>
    </Envelope>"""


def _setup_overrides(vault, issuer, siem, ledger):
    app.dependency_overrides[get_token_vault] = lambda: vault
    app.dependency_overrides[get_issuer_client] = lambda: issuer
    app.dependency_overrides[get_siem_client] = lambda: siem
    app.dependency_overrides[get_ledger] = lambda: ledger


def test_pacs008_happy_path_and_no_pan_in_logs(caplog):
    vault = FakeTokenVault()
    issuer = FakeIssuer(timeout_on_0200=False)
    siem = FakeSiem()
    ledger = TransactionLedger()
    _setup_overrides(vault, issuer, siem, ledger)

    uetr = str(uuid.uuid4())
    with caplog.at_level(logging.DEBUG):
        client = TestClient(app)
        resp = client.post(
            "/iso20022/pacs008",
            content=_sample_pacs008(uetr, creditor_name="Very Long Creditor Name Exceeding Forty Characters Limit"),
            headers={"Content-Type": "application/xml"},
        )

    assert resp.status_code == 200
    assert resp.headers["X-UETR"] == uetr
    assert resp.headers["X-DE39"] == "00"
    assert "TRNR" in resp.headers["X-Truncation-Codes"]
    assert "TRFR" in resp.headers["X-Truncation-Codes"]
    assert f"<OrgnlUETR>{uetr}</OrgnlUETR>" in resp.text
    assert "<TxSts>ACSC</TxSts>" in resp.text
    # PAN must never appear in logs or response
    assert TEST_PAN not in resp.text
    assert TEST_PAN not in caplog.text

    # camt.053 must contain the UETR
    stmt_resp = client.get("/iso20022/camt053")
    assert stmt_resp.status_code == 200
    assert f"<UETR>{uetr}</UETR>" in stmt_resp.text
    app.dependency_overrides.clear()


def test_pacs008_invalid_rejected_before_issuer_or_vault():
    vault = FakeTokenVault()
    issuer = FakeIssuer()
    siem = FakeSiem()
    ledger = TransactionLedger()
    _setup_overrides(vault, issuer, siem, ledger)

    bad_xml = _sample_pacs008(str(uuid.uuid4())).replace("<Ctry>CL</Ctry>", "")
    client = TestClient(app)
    resp = client.post("/iso20022/pacs008", content=bad_xml, headers={"Content-Type": "application/xml"})

    assert resp.status_code == 422
    assert vault.detokenize_calls == 0
    assert len(issuer.sent_frames) == 0
    app.dependency_overrides.clear()


def test_pacs008_timeout_triggers_0420_preserving_stan_rrn_and_uetr():
    vault = FakeTokenVault()
    issuer = FakeIssuer(timeout_on_0200=True)
    siem = FakeSiem()
    ledger = TransactionLedger()
    _setup_overrides(vault, issuer, siem, ledger)

    uetr = str(uuid.uuid4())
    client = TestClient(app)
    resp = client.post(
        "/iso20022/pacs008",
        content=_sample_pacs008(uetr),
        headers={"Content-Type": "application/xml", "Accept": "application/json"},
    )

    assert resp.status_code == 200
    data = resp.json()
    assert data["uetr"] == uetr
    assert data["reversed_on_timeout"] is True
    assert data["tx_status"] == "RJCT"
    assert f"<OrgnlUETR>{uetr}</OrgnlUETR>" in data["pacs002_xml"]
    assert f"<UETR>{uetr}</UETR>" in data["camt054_xml"]

    assert [mti for mti, _ in issuer.sent_frames] == ["0200", "0420"]
    fields_0200 = issuer.sent_frames[0][1]
    fields_0420 = issuer.sent_frames[1][1]
    assert fields_0200[11] == fields_0420[11]  # Exact STAN preserved
    assert fields_0200[37] == fields_0420[37]  # Exact RRN preserved
    assert any(ev["event_type"] == "ISO8583_TIMEOUT_REVERSAL" for ev in siem.events)
    app.dependency_overrides.clear()


def test_pain001_and_pacs004_endpoints():
    vault = FakeTokenVault()
    issuer = FakeIssuer(timeout_on_0200=False)
    siem = FakeSiem()
    ledger = TransactionLedger()
    _setup_overrides(vault, issuer, siem, ledger)

    uetr = str(uuid.uuid4())
    pain001_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
    <Envelope>
      <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02">
        <Fr><FIId><FinInstnId><BICFI>MRCHUS33XXX</BICFI></FinInstnId></FIId></Fr>
        <To><FIId><FinInstnId><BICFI>ORCHUS33XXX</BICFI></FinInstnId></FIId></To>
        <BizMsgIdr>PAIN-1</BizMsgIdr>
        <MsgDefIdr>pain.001.001.09</MsgDefIdr>
        <CreDt>2026-12-11T15:00:00Z</CreDt>
      </AppHdr>
      <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09">
        <CstmrCdtTrfInitn>
          <GrpHdr><MsgId>PAIN-1</MsgId><CreDtTm>2026-12-11T15:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs></GrpHdr>
          <PmtInf>
            <Dbtr><Nm>Bob</Nm><PstlAdr><TwnNm>Santiago</TwnNm><Ctry>CL</Ctry></PstlAdr></Dbtr>
            <DbtrAcct><Id><Othr><Id>tok_v1_9f8a7b6c5d4e3f2a1b0c9d8e</Id></Othr></Id></DbtrAcct>
            <CdtTrfTxInf>
              <PmtId><EndToEndId>E2E-PAIN-1</EndToEndId><UETR>{uetr}</UETR></PmtId>
              <Amt><InstdAmt Ccy="USD">10.00</InstdAmt></Amt>
              <Cdtr><Nm>Shop</Nm><PstlAdr><TwnNm>Lima</TwnNm><Ctry>PE</Ctry></PstlAdr></Cdtr>
            </CdtTrfTxInf>
          </PmtInf>
        </CstmrCdtTrfInitn>
      </Document>
    </Envelope>"""

    client = TestClient(app)
    r1 = client.post("/iso20022/pain001", content=pain001_xml, headers={"Content-Type": "application/xml"})
    assert r1.status_code == 200
    orig_stan = r1.headers["X-STAN"]
    orig_rrn = r1.headers["X-RRN"]

    pacs004_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
    <Envelope>
      <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02">
        <Fr><FIId><FinInstnId><BICFI>MRCHUS33XXX</BICFI></FinInstnId></FIId></Fr>
        <To><FIId><FinInstnId><BICFI>ORCHUS33XXX</BICFI></FinInstnId></FIId></To>
        <BizMsgIdr>RTR-1</BizMsgIdr>
        <MsgDefIdr>pacs.004.001.09</MsgDefIdr>
        <CreDt>2026-12-11T15:05:00Z</CreDt>
      </AppHdr>
      <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.004.001.09">
        <PmtRtr>
          <GrpHdr><MsgId>RTR-1</MsgId><CreDtTm>2026-12-11T15:05:00Z</CreDtTm><NbOfTxs>1</NbOfTxs></GrpHdr>
          <TxInf>
            <RtrId>RTR-TX-1</RtrId>
            <OrgnlEndToEndId>E2E-PAIN-1</OrgnlEndToEndId>
            <UETR>{uetr}</UETR>
            <RtrdIntrBkSttlmAmt Ccy="USD">10.00</RtrdIntrBkSttlmAmt>
            <Dbtr><Nm>Bob</Nm><PstlAdr><TwnNm>Santiago</TwnNm><Ctry>CL</Ctry></PstlAdr></Dbtr>
            <DbtrAcct><Id><Othr><Id>tok_v1_9f8a7b6c5d4e3f2a1b0c9d8e</Id></Othr></Id></DbtrAcct>
          </TxInf>
        </PmtRtr>
      </Document>
    </Envelope>"""

    r2 = client.post("/iso20022/pacs004", content=pacs004_xml, headers={"Content-Type": "application/xml"})
    assert r2.status_code == 200
    assert r2.headers["X-UETR"] == uetr
    assert r2.headers["X-STAN"] == orig_stan
    assert r2.headers["X-RRN"] == orig_rrn
    app.dependency_overrides.clear()
