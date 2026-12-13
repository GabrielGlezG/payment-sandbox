"""Automated PCI DSS detection rules for mini-siem."""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from .models import AlertRecord, EventIn, StoredEvent

PAN_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
SAD_FIELD_NAMES = {"cvv", "cvc", "pin", "pin_clear", "pan", "card_number"}

CONTROL_FAILURE_EVENTS = {
    "mac_verifier_down",
    "mac_verification_failed",
    "control_failure",
    "hsm_unavailable",
    "tls_failure",
    "detokenize_unauthorized",
    "pci_boundary_violation",
    "token_ownership_violation",
}

LOG_REVIEW_ANOMALY_EVENTS = {
    "daily_log_review",
    "auth_failed",
    "mfa_failed",
    "unauthorized_access",
    "schema_validation_failed",
    "anomaly_detected",
}


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def luhn_check(digits: str) -> bool:
    """Validate a numeric sequence using the Luhn algorithm."""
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


def find_luhn_matches(text: str) -> list[str]:
    """Return masked PAN candidates that pass the Luhn check."""
    matches: list[str] = []
    for raw in PAN_CANDIDATE_RE.findall(text):
        digits = re.sub(r"[ -]", "", raw)
        if luhn_check(digits):
            matches.append(f"{digits[:4]}****{digits[-4:]}")
    return matches


def redact_luhn_in_text(text: str) -> str:
    """Mask any Luhn-valid PAN sequences in text before persisting."""
    def _replace(match: re.Match[str]) -> str:
        raw = match.group(0)
        digits = re.sub(r"[ -]", "", raw)
        if luhn_check(digits):
            return f"{digits[:4]}****{digits[-4:]}"
        return raw

    return PAN_CANDIDATE_RE.sub(_replace, text)


def redact_sensitive_obj(obj: Any) -> Any:
    """Recursively mask Luhn PANs and SAD fields in structured payloads before storage."""
    if isinstance(obj, str):
        return redact_luhn_in_text(obj)
    if isinstance(obj, list):
        return [redact_sensitive_obj(item) for item in obj]
    if isinstance(obj, dict):
        sanitized: dict[str, Any] = {}
        for key, value in obj.items():
            if key.lower() in SAD_FIELD_NAMES and value not in (None, "", "***REDACTED***"):
                sanitized[key] = "***REDACTED***"
            else:
                sanitized[key] = redact_sensitive_obj(value)
        return sanitized
    return obj


def _find_sad_keys(obj: Any) -> list[str]:
    """Detect cleartext SAD/PAN field names with non-empty values in a payload."""
    found: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key.lower() in SAD_FIELD_NAMES and value not in (None, "", "***REDACTED***"):
                found.append(key)
            found.extend(_find_sad_keys(value))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_find_sad_keys(item))
    return found


def evaluate_event(
    raw_event: EventIn,
    stored_event: StoredEvent,
    recent_events: list[StoredEvent],
) -> list[AlertRecord]:
    """Evaluate PCI DSS Req. 10.4.1.1, 10.7.2 and 12.10.7 on an ingested event."""
    alerts: list[AlertRecord] = []
    now_utc = utc_now_iso()

    # Req. 12.10.7: Shadow Data / PAN leak detection outside token-vault-hsm
    if raw_event.source_service != "token-vault-hsm":
        serialized = f"{raw_event.message} {json.dumps(raw_event.payload, ensure_ascii=False)}"
        luhn_hits = find_luhn_matches(serialized)
        sad_keys = _find_sad_keys(raw_event.payload)
        if luhn_hits or sad_keys or raw_event.event_type == "pan_leak_detected":
            alerts.append(
                AlertRecord(
                    alert_id=f"alrt_{uuid.uuid4().hex[:16]}",
                    rule_id="PCI-DSS-12.10.7",
                    severity="CRITICAL",
                    title="Detección de fuga de PAN/SAD fuera del CDE (Shadow Data)",
                    description=(
                        f"Se detectó posible exposición de datos de tarjeta en '{raw_event.source_service}' "
                        "fuera de token-vault-hsm."
                    ),
                    source_service=raw_event.source_service,
                    event_id=stored_event.event_id,
                    created_at_utc=now_utc,
                    evidence={
                        "masked_pans": luhn_hits,
                        "sad_fields": sorted(set(sad_keys)),
                        "event_type": raw_event.event_type,
                    },
                )
            )

    # Req. 10.7.2: Critical security control failure detection
    lower_type = raw_event.event_type.lower()
    lower_msg = raw_event.message.lower()
    is_control_failure = (
        lower_type in CONTROL_FAILURE_EVENTS
        or (
            raw_event.severity == "CRITICAL"
            and any(kw in lower_type or kw in lower_msg for kw in ("mac", "control", "hsm", "tls", "boundary"))
        )
    )
    if is_control_failure:
        alerts.append(
            AlertRecord(
                alert_id=f"alrt_{uuid.uuid4().hex[:16]}",
                rule_id="PCI-DSS-10.7.2",
                severity="CRITICAL",
                title="Fallo de control crítico de seguridad",
                description=(
                    f"Fallo o degradación de control de seguridad en '{raw_event.source_service}': "
                    f"{raw_event.event_type}."
                ),
                source_service=raw_event.source_service,
                event_id=stored_event.event_id,
                created_at_utc=now_utc,
                evidence={
                    "event_type": raw_event.event_type,
                    "correlation_id": raw_event.correlation_id,
                },
            )
        )

    # Req. 10.4.1.1: Automated log review & anomaly detection
    recent_anomalies = [
        ev
        for ev in recent_events[-50:]
        if ev.source_service == raw_event.source_service and ev.severity in {"WARNING", "HIGH", "CRITICAL"}
    ]
    is_review_trigger = (
        lower_type in LOG_REVIEW_ANOMALY_EVENTS
        or len(recent_anomalies) >= 3
    )
    if is_review_trigger:
        alerts.append(
            AlertRecord(
                alert_id=f"alrt_{uuid.uuid4().hex[:16]}",
                rule_id="PCI-DSS-10.4.1.1",
                severity="HIGH" if raw_event.severity != "CRITICAL" else "CRITICAL",
                title="Revisión automática de logs y detección de anomalías",
                description=(
                    f"Anomalía o revisión de logs críticos activada para '{raw_event.source_service}' "
                    f"(evento: {raw_event.event_type})."
                ),
                source_service=raw_event.source_service,
                event_id=stored_event.event_id,
                created_at_utc=now_utc,
                evidence={
                    "event_type": raw_event.event_type,
                    "recent_elevated_events": len(recent_anomalies),
                },
            )
        )

    # Req. 11.6.1 / 6.4.3: CSP & unauthorized script/tampering detection
    if lower_type in {"csp_violation", "sri_integrity_failure"}:
        alerts.append(
            AlertRecord(
                alert_id=f"alrt_{uuid.uuid4().hex[:16]}",
                rule_id="PCI-DSS-11.6.1",
                severity="CRITICAL",
                title="Violación CSP / Integridad de scripts de pago (Req. 6.4.3 / 11.6.1)",
                description=(
                    f"El navegador reportó una violación CSP o de script no autorizado en '{raw_event.source_service}'."
                ),
                source_service=raw_event.source_service,
                event_id=stored_event.event_id,
                created_at_utc=now_utc,
                evidence={
                    "event_type": raw_event.event_type,
                    "message": raw_event.message[:300],
                },
            )
        )

    # Req. 6.4.2: WAF blocked attack / ModSecurity CRS alert
    if lower_type in {"waf_block", "waf_alert"}:
        alerts.append(
            AlertRecord(
                alert_id=f"alrt_{uuid.uuid4().hex[:16]}",
                rule_id="PCI-DSS-6.4.2",
                severity="HIGH",
                title="Ataque web bloqueado por WAF ModSecurity CRS (Req. 6.4.2)",
                description=(
                    f"El WAF bloqueó o detectó una solicitud maliciosa: {raw_event.message[:200]}"
                ),
                source_service=raw_event.source_service,
                event_id=stored_event.event_id,
                created_at_utc=now_utc,
                evidence={
                    "event_type": raw_event.event_type,
                },
            )
        )

    # Temporal correlation 1: Card testing (>10 DE 39 51/96 rejections in 60s)
    now_dt = datetime.now(timezone.utc)
    recent_60s = []
    for ev in recent_events[-200:]:
        try:
            ev_dt = datetime.fromisoformat(ev.created_at_utc)
            if (now_dt - ev_dt).total_seconds() <= 60:
                recent_60s.append(ev)
        except Exception:
            continue

    de39_rejects = [
        ev for ev in recent_60s
        if str((ev.payload or {}).get("de39", "")) in {"51", "96"}
        or str((ev.payload or {}).get("response_code", "")) in {"51", "96"}
    ]
    if len(de39_rejects) > 10:
        alerts.append(
            AlertRecord(
                alert_id=f"alrt_{uuid.uuid4().hex[:16]}",
                rule_id="PCI-DSS-10.4.1.1-CARD-TESTING",
                severity="CRITICAL",
                title="Posible ataque de Card Testing (>10 rechazos DE 39 en 60s)",
                description=f"Se correlacionaron {len(de39_rejects)} rechazos DE 39 (51/96) en los últimos 60 segundos.",
                source_service=raw_event.source_service,
                event_id=stored_event.event_id,
                created_at_utc=now_utc,
                evidence={"count_60s": len(de39_rejects), "window_seconds": 60},
            )
        )

    # Temporal correlation 2: MFA / login brute force (>=5 failures in 60s)
    mfa_failures = [
        ev for ev in recent_60s
        if ev.event_type.lower() in {"mfa_failed", "auth_failed", "login_lockout"}
    ]
    if len(mfa_failures) >= 5:
        alerts.append(
            AlertRecord(
                alert_id=f"alrt_{uuid.uuid4().hex[:16]}",
                rule_id="PCI-DSS-8.3.4-MFA-BRUTE-FORCE",
                severity="CRITICAL",
                title="Posible ataque de fuerza bruta MFA / credenciales",
                description=f"Se detectaron {len(mfa_failures)} fallos de autenticación/MFA en los últimos 60 segundos.",
                source_service=raw_event.source_service,
                event_id=stored_event.event_id,
                created_at_utc=now_utc,
                evidence={"count_60s": len(mfa_failures), "window_seconds": 60},
            )
        )

    return alerts
