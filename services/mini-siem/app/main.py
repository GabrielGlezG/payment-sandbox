"""FastAPI application for mini-siem (:8004)."""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import FastAPI, Query, Request
from fastapi.responses import PlainTextResponse

from .models import (
    AlertRecord,
    AnciEarlyWarningReport,
    EventIn,
    EventIngestResponse,
    StoredEvent,
)
from .storage import SiemStorage

app = FastAPI(title="mini-siem", version="1.0.0")


def get_storage() -> SiemStorage:
    """Return configured SiemStorage instance."""
    events_path = os.getenv("SIEM_EVENTS_PATH", "/data/siem_events.jsonl")
    alerts_path = os.getenv("SIEM_ALERTS_PATH", "/data/siem_alerts.jsonl")
    return SiemStorage(events_path=events_path, alerts_path=alerts_path)


@app.get("/health")
def health() -> dict[str, str]:
    """Healthcheck endpoint."""
    return {"status": "ok", "service": "mini-siem"}


@app.post("/events", response_model=EventIngestResponse, status_code=201)
def ingest_event(event: EventIn) -> EventIngestResponse:
    """Ingest an immutable UTC event and evaluate PCI DSS rules."""
    storage = get_storage()
    stored, alerts = storage.ingest_event(event)
    return EventIngestResponse(event=stored, alerts_triggered=alerts)


@app.post("/csp-reports", status_code=201)
async def ingest_csp_report(request: Request) -> dict[str, object]:
    """Ingest browser CSP report-to / report-uri payloads (PCI Req. 6.4.3 & 11.6.1)."""
    raw_body = await request.json()
    reports = raw_body if isinstance(raw_body, list) else [raw_body]
    storage = get_storage()
    triggered: list[dict[str, object]] = []
    for item in reports:
        if not isinstance(item, dict):
            continue
        body = item.get("body") or item.get("csp-report") or item
        blocked = (
            body.get("blockedURL")
            or body.get("blocked-uri")
            or "unknown"
        )
        directive = (
            body.get("effectiveDirective")
            or body.get("violated-directive")
            or "unknown"
        )
        ev = EventIn(
            source_service="merchant-ui",
            event_type="csp_violation",
            severity="CRITICAL",
            message=f"CSP violation directive={directive} blocked={blocked}",
            payload=item if isinstance(item, dict) else {"raw": str(item)},
        )
        _, alerts = storage.ingest_event(ev)
        triggered.extend(a.model_dump() for a in alerts)
    return {"status": "accepted", "alerts_triggered": triggered}


@app.post("/waf-logs", response_model=EventIngestResponse, status_code=201)
async def ingest_waf_log(request: Request) -> EventIngestResponse:
    """Ingest ModSecurity CRS WAF JSON audit events (PCI Req. 6.4.2)."""
    data = await request.json()
    msg = (
        data.get("message")
        or (data.get("transaction", {}).get("messages", [{}])[0].get("message") if isinstance(data.get("transaction"), dict) else None)
        or "WAF ModSecurity rule triggered"
    )
    ev = EventIn(
        source_service="waf",
        event_type="waf_block",
        severity="HIGH",
        message=str(msg)[:400],
        payload=data if isinstance(data, dict) else {"raw": str(data)},
    )
    storage = get_storage()
    stored, alerts = storage.ingest_event(ev)
    return EventIngestResponse(event=stored, alerts_triggered=alerts)


@app.get("/events", response_model=list[StoredEvent])
def list_events(
    limit: int = Query(default=100, ge=1, le=1000),
    event_type: str | None = Query(default=None),
    source_service: str | None = Query(default=None),
    correlation_id: str | None = Query(default=None),
    since: str | None = Query(default=None),
    until: str | None = Query(default=None),
) -> list[StoredEvent]:
    """List ingested immutable UTC events with optional forensic filters."""
    items = get_storage().list_events(limit=1000)
    if event_type:
        items = [e for e in items if e.event_type == event_type]
    if source_service:
        items = [e for e in items if e.source_service == source_service]
    if correlation_id:
        items = [e for e in items if (e.correlation_id or "") == correlation_id]
    if since:
        items = [e for e in items if e.created_at_utc >= since]
    if until:
        items = [e for e in items if e.created_at_utc <= until]
    return items[-limit:]


@app.get("/alerts", response_model=list[AlertRecord])
def list_alerts(
    rule_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    source_service: str | None = Query(default=None),
) -> list[AlertRecord]:
    """List automated PCI DSS alerts (Req. 10.4.1.1, 10.7.2, 12.10.7)."""
    return get_storage().list_alerts(
        rule_id=rule_id,
        severity=severity,
        source_service=source_service,
    )


@app.post("/reviews/run", response_model=EventIngestResponse)
def run_log_review() -> EventIngestResponse:
    """Trigger an explicit PCI DSS Req. 10.4.1.1 daily/periodic log review."""
    storage = get_storage()
    events = storage.list_events()
    elevated = [e for e in events if e.severity in {"WARNING", "HIGH", "CRITICAL"}]
    review_event = EventIn(
        source_service="mini-siem",
        event_type="daily_log_review",
        severity="HIGH" if elevated else "INFO",
        message=f"Revisión periódica Req. 10.4.1.1 completada: {len(events)} eventos, {len(elevated)} elevados.",
        payload={"total_events": len(events), "elevated_events": len(elevated)},
    )
    stored, alerts = storage.ingest_event(review_event)
    return EventIngestResponse(event=stored, alerts_triggered=alerts)


def _build_anci_report() -> AnciEarlyWarningReport:
    storage = get_storage()
    all_alerts = storage.list_alerts()
    critical_alerts = [
        a
        for a in all_alerts
        if a.severity == "CRITICAL" or a.rule_id in {"PCI-DSS-10.7.2", "PCI-DSS-12.10.7", "PCI-DSS-11.6.1"}
    ]

    now = datetime.now(timezone.utc)
    if critical_alerts:
        earliest = min(datetime.fromisoformat(a.created_at_utc) for a in critical_alerts)
        deadline = earliest + timedelta(hours=3)
        detected_iso = earliest.isoformat()
        status: Literal["NO_ACTIVE_INCIDENTS", "EARLY_WARNING_REQUIRED"] = "EARLY_WARNING_REQUIRED"
        affected = sorted({a.source_service for a in critical_alerts})
        rules_hit = sorted({a.rule_id for a in critical_alerts})
        summary = (
            f"Se detectaron {len(critical_alerts)} alerta(s) crítica(s) ({', '.join(rules_hit)}) "
            f"afectando a: {', '.join(affected)}. Se requiere envío de Alerta Temprana ANCI dentro de 3 horas."
        )
    else:
        deadline = now + timedelta(hours=3)
        detected_iso = None
        status = "NO_ACTIVE_INCIDENTS"
        affected = []
        summary = "Sin incidentes críticos activos que requieran Alerta Temprana ANCI."

    return AnciEarlyWarningReport(
        report_id=f"anci_{uuid.uuid4().hex[:12]}",
        generated_at_utc=now.isoformat(),
        incident_detected_at_utc=detected_iso,
        notification_deadline_utc=deadline.isoformat(),
        sla_hours=3,
        status=status,
        incident_count=len(critical_alerts),
        affected_services=affected,
        critical_alerts=critical_alerts,
        summary=summary,
        recommended_actions=[
            "Aislar componente o servicio afectado y preservar logs inmutables UTC.",
            "Verificar integridad de controles criptográficos (MAC HSM / TLS / segmentación CDE).",
            "Notificar a ANCI dentro de la ventana de 3 horas con evidencia preliminar.",
        ],
    )


@app.get("/reports/anci-early-warning", response_model=AnciEarlyWarningReport)
def get_anci_early_warning(
    format: Literal["json", "markdown"] = Query(default="json"),
):
    """Generate 3-hour ANCI early warning report in JSON or Markdown."""
    report = _build_anci_report()
    if format == "markdown":
        lines = [
            "# Reporte de Alerta Temprana ANCI (Ventana 3 Horas)",
            "",
            f"- **ID Reporte:** `{report.report_id}`",
            f"- **Estado:** `{report.status}`",
            f"- **Generado (UTC):** `{report.generated_at_utc}`",
            f"- **Detección Inicial (UTC):** `{report.incident_detected_at_utc or 'N/A'}`",
            f"- **Plazo Límite ANCI (3h UTC):** `{report.notification_deadline_utc}`",
            f"- **Incidentes Críticos:** {report.incident_count}",
            f"- **Servicios Afectados:** {', '.join(report.affected_services) or 'Ninguno'}",
            "",
            "## Resumen Ejecutivo",
            report.summary,
            "",
            "## Alertas Críticas Asociadas",
        ]
        if report.critical_alerts:
            for alert in report.critical_alerts:
                lines.append(
                    f"- **[{alert.rule_id}]** `{alert.created_at_utc}` | `{alert.source_service}` | {alert.title}"
                )
        else:
            lines.append("- Sin alertas críticas registradas.")
        lines.extend(["", "## Acciones Recomendadas"])
        for action in report.recommended_actions:
            lines.append(f"- {action}")
        return PlainTextResponse("\n".join(lines), media_type="text/markdown")
    return report
