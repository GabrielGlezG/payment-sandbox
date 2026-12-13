"""ISO 20022 XML validation, CBPR+ enforcement, truncation tracking, and XML builders."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
import re
from typing import Optional
import uuid

from lxml import etree


UUID_V4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
CTRY_RE = re.compile(r"^[A-Z]{2}$")
CCY_RE = re.compile(r"^[A-Z]{3}$")

SAFE_XML_PARSER = etree.XMLParser(
    resolve_entities=False,
    no_network=True,
    dtd_validation=False,
    huge_tree=False,
)

EXPECTED_DOC_ROOTS = {
    "pain.001": "CstmrCdtTrfInitn",
    "pacs.008": "FIToFICstmrCdtTrf",
    "pacs.004": "PmtRtr",
}


class ISO20022ValidationError(ValueError):
    """Raised when an ISO 20022 XML message fails XSD or CBPR+ validation."""


@dataclass(frozen=True)
class TruncationRecord:
    """Explicit truncation record (TRNR / TRFR) for ISO 20022 -> ISO 8583 mapping."""

    code: str  # "TRNR" (Name/Remittance) or "TRFR" (Reference/ID)
    source_field: str
    target_de: str
    original_length: int
    truncated_length: int
    truncated_value: str

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "source_field": self.source_field,
            "target_de": self.target_de,
            "original_length": self.original_length,
            "truncated_length": self.truncated_length,
            "truncated_value": self.truncated_value,
        }


@dataclass
class ParsedISO20022Message:
    """Validated and extracted fields from an ISO 20022 message."""

    message_type: str
    uetr: str
    msg_id: str
    end_to_end_id: str
    amount: Decimal
    currency: str
    token: str
    debtor_name: str
    creditor_name: str
    debtor_town: str
    debtor_country: str
    remittance_info: str = ""
    original_stan: Optional[str] = None
    original_rrn: Optional[str] = None
    truncations: list[TruncationRecord] = field(default_factory=list)


def _local_name(el: etree._Element) -> str:
    return etree.QName(el.tag).localname


def _xpath_text(root: etree._Element, local_tag: str) -> Optional[str]:
    nodes = root.xpath(f".//*[local-name()='{local_tag}']")
    for node in nodes:
        if node.text and node.text.strip():
            return node.text.strip()
    return None


def _find_xsd_file(xsd_dir: Path, prefix: str) -> Optional[Path]:
    if not xsd_dir.exists():
        return None
    matches = sorted(xsd_dir.glob(f"{prefix}*.xsd"))
    return matches[0] if matches else None


def _validate_with_xsd_if_present(element: etree._Element, xsd_path: Optional[Path], label: str) -> None:
    if xsd_path is None:
        return
    try:
        schema_doc = etree.parse(str(xsd_path), SAFE_XML_PARSER)
        schema = etree.XMLSchema(schema_doc)
    except Exception as exc:  # pragma: no cover - defensive around external XSD files
        raise ISO20022ValidationError(f"Failed to load XSD schema for {label}: {exc}") from exc

    xsd_ns = (schema_doc.getroot().attrib.get("targetNamespace") or "").strip()
    elem_ns = (etree.QName(element.tag).namespace or "").strip()
    if xsd_ns and elem_ns and xsd_ns != elem_ns:
        # Namespace version differs (e.g. .08 message vs .13 XSD); structural CBPR+ checks still apply.
        return

    if not schema.validate(element):
        errors = "; ".join(str(err.message) for err in schema.error_log)[:500]
        raise ISO20022ValidationError(f"XSD validation failed for {label}: {errors}")


def validate_and_parse_iso20022(
    xml_bytes: bytes,
    expected_msg_type: str,
    xsd_dir: Optional[str] = None,
) -> ParsedISO20022Message:
    """Validate head.001 + Document XML (XSD if available + strict CBPR+ rules) and extract fields."""
    if not xml_bytes or not xml_bytes.strip():
        raise ISO20022ValidationError("Empty XML payload.")

    try:
        root = etree.fromstring(xml_bytes, SAFE_XML_PARSER)
    except etree.XMLSyntaxError as exc:
        raise ISO20022ValidationError(f"Malformed XML: {exc}") from exc

    app_hdrs = root.xpath(".//*[local-name()='AppHdr']")
    documents = root.xpath(".//*[local-name()='Document']")
    if _local_name(root) == "AppHdr":
        app_hdrs = [root]
    if _local_name(root) == "Document":
        documents = [root]

    if not app_hdrs:
        raise ISO20022ValidationError("Missing mandatory head.001 <AppHdr> envelope.")
    if not documents:
        raise ISO20022ValidationError("Missing mandatory <Document> payload.")

    app_hdr = app_hdrs[0]
    document = documents[0]

    # Optional official XSD validation when .xsd files are present in resources/
    if xsd_dir:
        xsd_path_obj = Path(xsd_dir)
        _validate_with_xsd_if_present(app_hdr, _find_xsd_file(xsd_path_obj, "head.001"), "head.001")
        _validate_with_xsd_if_present(
            document,
            _find_xsd_file(xsd_path_obj, expected_msg_type),
            expected_msg_type,
        )

    # Strict head.001 structural checks
    for required_hdr_tag in ("Fr", "To", "BizMsgIdr", "MsgDefIdr", "CreDt"):
        if not app_hdr.xpath(f"./*[local-name()='{required_hdr_tag}']"):
            raise ISO20022ValidationError(
                f"Invalid head.001 <AppHdr>: missing mandatory <{required_hdr_tag}>."
            )

    msg_def_idr = _xpath_text(app_hdr, "MsgDefIdr") or ""
    if not msg_def_idr.startswith(expected_msg_type):
        raise ISO20022ValidationError(
            f"MsgDefIdr '{msg_def_idr}' does not match expected message type '{expected_msg_type}'."
        )

    expected_doc_child = EXPECTED_DOC_ROOTS[expected_msg_type]
    doc_children = [child for child in document if isinstance(child.tag, str)]
    if not doc_children or _local_name(doc_children[0]) != expected_doc_child:
        raise ISO20022ValidationError(
            f"<Document> must contain <{expected_doc_child}> for {expected_msg_type}."
        )

    # Mandatory UETR (UUID v4)
    uetr = _xpath_text(document, "UETR")
    if not uetr:
        raise ISO20022ValidationError("Missing mandatory <UETR> (UUID v4).")
    if not UUID_V4_RE.match(uetr):
        raise ISO20022ValidationError(f"Invalid <UETR> '{uetr}': must be a valid UUID v4.")
    # Confirm via stdlib uuid
    try:
        parsed_uuid = uuid.UUID(uetr)
        if parsed_uuid.version != 4:
            raise ISO20022ValidationError(f"Invalid <UETR> '{uetr}': UUID version must be 4.")
    except ValueError as exc:
        raise ISO20022ValidationError(f"Invalid <UETR> '{uetr}': {exc}") from exc

    # Mandatory structured postal addresses (<PstlAdr> with <TwnNm> and <Ctry>)
    pstl_adrs = document.xpath(".//*[local-name()='PstlAdr']")
    if not pstl_adrs:
        raise ISO20022ValidationError(
            "Missing mandatory structured <PstlAdr> with <TwnNm> and <Ctry>."
        )

    first_town = ""
    first_ctry = ""
    for adr in pstl_adrs:
        twn_nm = _xpath_text(adr, "TwnNm")
        ctry = _xpath_text(adr, "Ctry")
        if not twn_nm:
            raise ISO20022ValidationError("Structured <PstlAdr> is missing mandatory <TwnNm>.")
        if not ctry or not CTRY_RE.match(ctry):
            raise ISO20022ValidationError(
                "Structured <PstlAdr> is missing valid ISO 3166-1 alpha-2 <Ctry>."
            )
        if not first_town:
            first_town = twn_nm
            first_ctry = ctry

    # Amount & Currency
    amt_nodes = document.xpath(
        ".//*[local-name()='InstdAmt' or local-name()='IntrBkSttlmAmt' or local-name()='RtrdIntrBkSttlmAmt']"
    )
    if not amt_nodes or not (amt_nodes[0].text and amt_nodes[0].text.strip()):
        raise ISO20022ValidationError("Missing mandatory transaction amount element.")
    amt_node = amt_nodes[0]
    ccy = (amt_node.attrib.get("Ccy") or "").strip().upper()
    if not CCRY_VALID(ccy):
        raise ISO20022ValidationError(f"Invalid or missing Ccy attribute '{ccy}' on amount.")
    try:
        amount = Decimal(amt_node.text.strip())
    except InvalidOperation as exc:
        raise ISO20022ValidationError(f"Invalid numeric amount '{amt_node.text}': {exc}") from exc
    if amount <= 0:
        raise ISO20022ValidationError("Transaction amount must be strictly positive.")

    # Token extraction (from DbtrAcct/Id/Othr/Id, CdtrAcct/Id/Othr/Id, or Token)
    token = _extract_token(document)
    if not token:
        raise ISO20022ValidationError("Missing payment token reference in account/token element.")

    msg_id = _xpath_text(document, "MsgId") or _xpath_text(app_hdr, "BizMsgIdr") or uetr
    end_to_end_id = (
        _xpath_text(document, "EndToEndId")
        or _xpath_text(document, "OrgnlEndToEndId")
        or _xpath_text(document, "RtrId")
        or msg_id
    )
    debtor_name = _extract_party_name(document, "Dbtr") or "UNKNOWN DEBTOR"
    creditor_name = _extract_party_name(document, "Cdtr") or "UNKNOWN CREDITOR"
    remittance_info = _xpath_text(document, "Ustrd") or ""

    original_stan = _xpath_text(document, "STAN")
    original_rrn = _xpath_text(document, "RRN")

    return ParsedISO20022Message(
        message_type=expected_msg_type,
        uetr=str(parsed_uuid),
        msg_id=msg_id,
        end_to_end_id=end_to_end_id,
        amount=amount,
        currency=ccy,
        token=token,
        debtor_name=debtor_name,
        creditor_name=creditor_name,
        debtor_town=first_town,
        debtor_country=first_ctry,
        remittance_info=remittance_info,
        original_stan=original_stan,
        original_rrn=original_rrn,
    )


def CCRY_VALID(ccy: str) -> bool:
    return bool(CCY_RE.match(ccy))


def _extract_party_name(document: etree._Element, party_tag: str) -> Optional[str]:
    nodes = document.xpath(f".//*[local-name()='{party_tag}']/*[local-name()='Nm']")
    for node in nodes:
        if node.text and node.text.strip():
            return node.text.strip()
    return None


def _extract_token(document: etree._Element) -> Optional[str]:
    # Prefer explicit tok_v1_... in Othr/Id or Token
    candidates = document.xpath(
        ".//*[local-name()='DbtrAcct' or local-name()='CdtrAcct']//*[local-name()='Othr']/*[local-name()='Id']"
        " | .//*[local-name()='Token']"
        " | .//*[local-name()='Othr']/*[local-name()='Id']"
    )
    for node in candidates:
        if node.text and node.text.strip().startswith("tok_v1_"):
            return node.text.strip()
    for node in candidates:
        if node.text and node.text.strip():
            return node.text.strip()
    return None


def truncate_with_marker(
    value: str,
    max_length: int,
    code: str,
    source_field: str,
    target_de: str,
) -> tuple[str, Optional[TruncationRecord]]:
    """Truncate a long ISO 20022 string to fit ISO 8583 and emit a TRNR/TRFR record."""
    clean = (value or "").strip()
    if len(clean) <= max_length:
        return clean, None
    truncated = clean[:max_length]
    record = TruncationRecord(
        code=code,
        source_field=source_field,
        target_de=target_de,
        original_length=len(clean),
        truncated_length=len(truncated),
        truncated_value=truncated,
    )
    return truncated, record


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _xml_escape(val: str) -> str:
    return (
        val.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def build_pacs002_xml(
    *,
    uetr: str,
    msg_id: str,
    end_to_end_id: str,
    tx_status: str,
    de39: str,
    stan: str,
    rrn: str,
    reason_text: str = "",
    truncations: Optional[list[TruncationRecord]] = None,
) -> str:
    """Build head.001 + pacs.002.001.10 status report preserving the original UETR."""
    now = _utc_iso()
    resp_msg_id = f"PACS002-{stan}-{rrn}"
    trunc_notes = ""
    if truncations:
        joined = "; ".join(
            f"{t.code}:{t.source_field}->{t.target_de}({t.original_length}->{t.truncated_length})"
            for t in truncations
        )
        trunc_notes = f"<AddtlInf>{_xml_escape(joined)}</AddtlInf>"

    reason_block = ""
    if reason_text or de39 or trunc_notes:
        reason_block = (
            "<StsRsnInf>"
            f"<Rsn><Prtry>{_xml_escape(de39)}</Prtry></Rsn>"
            f"<AddtlInf>{_xml_escape(reason_text or f'ISO8583 DE39={de39} STAN={stan} RRN={rrn}')}</AddtlInf>"
            f"{trunc_notes}"
            "</StsRsnInf>"
        )

    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Envelope xmlns="urn:iso:std:iso:20022:tech:xsd:envelope">'
        '<AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02">'
        "<Fr><FIId><FinInstnId><BICFI>ORCHUS33XXX</BICFI></FinInstnId></FIId></Fr>"
        "<To><FIId><FinInstnId><BICFI>MRCHUS33XXX</BICFI></FinInstnId></FIId></To>"
        f"<BizMsgIdr>{_xml_escape(resp_msg_id)}</BizMsgIdr>"
        "<MsgDefIdr>pacs.002.001.10</MsgDefIdr>"
        f"<CreDt>{now}</CreDt>"
        "</AppHdr>"
        '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.002.001.10">'
        "<FIToFIPmtStsRpt>"
        f"<GrpHdr><MsgId>{_xml_escape(resp_msg_id)}</MsgId><CreDtTm>{now}</CreDtTm></GrpHdr>"
        "<TxInfAndSts>"
        f"<OrgnlGrpInf><OrgnlMsgId>{_xml_escape(msg_id)}</OrgnlMsgId>"
        "<OrgnlMsgNmId>pacs.008.001.08</OrgnlMsgNmId></OrgnlGrpInf>"
        f"<OrgnlEndToEndId>{_xml_escape(end_to_end_id)}</OrgnlEndToEndId>"
        f"<OrgnlUETR>{_xml_escape(uetr)}</OrgnlUETR>"
        f"<TxSts>{_xml_escape(tx_status)}</TxSts>"
        f"{reason_block}"
        "</TxInfAndSts>"
        "</FIToFIPmtStsRpt>"
        "</Document>"
        "</Envelope>"
    )


def build_camt054_xml(
    *,
    uetr: str,
    amount: Decimal,
    currency: str,
    tx_status: str,
    stan: str,
    rrn: str,
    cdt_dbt_ind: str = "DBIT",
) -> str:
    """Build head.001 + camt.054.001.08 debit/credit notification preserving UETR."""
    now = _utc_iso()
    ntf_id = f"CAMT054-{stan}-{rrn}"
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Envelope xmlns="urn:iso:std:iso:20022:tech:xsd:envelope">'
        '<AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02">'
        "<Fr><FIId><FinInstnId><BICFI>ORCHUS33XXX</BICFI></FinInstnId></FIId></Fr>"
        "<To><FIId><FinInstnId><BICFI>MRCHUS33XXX</BICFI></FinInstnId></FIId></To>"
        f"<BizMsgIdr>{_xml_escape(ntf_id)}</BizMsgIdr>"
        "<MsgDefIdr>camt.054.001.08</MsgDefIdr>"
        f"<CreDt>{now}</CreDt>"
        "</AppHdr>"
        '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.054.001.08">'
        "<BkToCstmrDbtCdtNtfctn>"
        f"<GrpHdr><MsgId>{_xml_escape(ntf_id)}</MsgId><CreDtTm>{now}</CreDtTm></GrpHdr>"
        "<Ntfctn>"
        f"<Id>{_xml_escape(ntf_id)}</Id>"
        "<Ntry>"
        f'<Amt Ccy="{_xml_escape(currency)}">{amount:.2f}</Amt>'
        f"<CdtDbtInd>{_xml_escape(cdt_dbt_ind)}</CdtDbtInd>"
        f"<Sts><Cd>{_xml_escape(tx_status)}</Cd></Sts>"
        "<NtryDtls><TxDtls><Refs>"
        f"<UETR>{_xml_escape(uetr)}</UETR>"
        f"<TxId>{_xml_escape(rrn)}</TxId>"
        f"<InstrId>{_xml_escape(stan)}</InstrId>"
        "</Refs></TxDtls></NtryDtls>"
        "</Ntry>"
        "</Ntfctn>"
        "</BkToCstmrDbtCdtNtfctn>"
        "</Document>"
        "</Envelope>"
    )


def build_camt053_xml(entries: list[dict]) -> str:
    """Build head.001 + camt.053.001.08 periodic statement preserving every UETR."""
    now = _utc_iso()
    stmt_id = f"CAMT053-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    ntry_blocks = []
    for entry in entries:
        ntry_blocks.append(
            "<Ntry>"
            f'<Amt Ccy="{_xml_escape(entry["currency"])}">{Decimal(str(entry["amount"])):.2f}</Amt>'
            f'<CdtDbtInd>{_xml_escape(entry.get("cdt_dbt_ind", "DBIT"))}</CdtDbtInd>'
            f'<Sts><Cd>{_xml_escape(entry["tx_status"])}</Cd></Sts>'
            "<NtryDtls><TxDtls><Refs>"
            f'<UETR>{_xml_escape(entry["uetr"])}</UETR>'
            f'<TxId>{_xml_escape(entry["rrn"])}</TxId>'
            f'<InstrId>{_xml_escape(entry["stan"])}</InstrId>'
            "</Refs></TxDtls></NtryDtls>"
            "</Ntry>"
        )

    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Envelope xmlns="urn:iso:std:iso:20022:tech:xsd:envelope">'
        '<AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02">'
        "<Fr><FIId><FinInstnId><BICFI>ORCHUS33XXX</BICFI></FinInstnId></FIId></Fr>"
        "<To><FIId><FinInstnId><BICFI>MRCHUS33XXX</BICFI></FinInstnId></FIId></To>"
        f"<BizMsgIdr>{_xml_escape(stmt_id)}</BizMsgIdr>"
        "<MsgDefIdr>camt.053.001.08</MsgDefIdr>"
        f"<CreDt>{now}</CreDt>"
        "</AppHdr>"
        '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">'
        "<BkToCstmrStmt>"
        f"<GrpHdr><MsgId>{_xml_escape(stmt_id)}</MsgId><CreDtTm>{now}</CreDtTm></GrpHdr>"
        "<Stmt>"
        f"<Id>{_xml_escape(stmt_id)}</Id>"
        f"{''.join(ntry_blocks)}"
        "</Stmt>"
        "</BkToCstmrStmt>"
        "</Document>"
        "</Envelope>"
    )
