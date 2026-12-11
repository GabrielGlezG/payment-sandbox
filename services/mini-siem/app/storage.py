"""Append-only immutable storage for mini-siem events and alerts."""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from pathlib import Path

from .models import AlertRecord, EventIn, StoredEvent
from .rules import evaluate_event, redact_luhn_in_text, redact_sensitive_obj, utc_now_iso


class SiemStorage:
    """Thread-safe append-only JSONL store with SHA-256 hash chaining."""

    def __init__(self, events_path: str | Path, alerts_path: str | Path) -> None:
        self.events_path = Path(events_path)
        self.alerts_path = Path(alerts_path)
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
        self.alerts_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _read_jsonl(self, path: Path) -> list[dict]:
        if not path.exists():
            return []
        records: list[dict] = []
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if stripped:
                    records.append(json.loads(stripped))
        return records

    def list_events(self, limit: int | None = None) -> list[StoredEvent]:
        with self._lock:
            rows = self._read_jsonl(self.events_path)
        events = [StoredEvent(**row) for row in rows]
        if limit is not None and limit > 0:
            return events[-limit:]
        return events

    def list_alerts(
        self,
        rule_id: str | None = None,
        severity: str | None = None,
        source_service: str | None = None,
    ) -> list[AlertRecord]:
        with self._lock:
            rows = self._read_jsonl(self.alerts_path)
        alerts = [AlertRecord(**row) for row in rows]
        if rule_id:
            alerts = [a for a in alerts if a.rule_id == rule_id]
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        if source_service:
            alerts = [a for a in alerts if a.source_service == source_service]
        return alerts

    def ingest_event(self, raw_event: EventIn) -> tuple[StoredEvent, list[AlertRecord]]:
        with self._lock:
            existing_rows = self._read_jsonl(self.events_path)
            existing_events = [StoredEvent(**row) for row in existing_rows]

            seq = len(existing_events) + 1
            prev_hash = existing_events[-1].event_hash if existing_events else "0" * 64
            timestamp_utc = utc_now_iso()
            event_id = f"evt_{uuid.uuid4().hex[:16]}"

            # Redact any raw PAN/SAD before persisting so SIEM storage never holds shadow data
            safe_message = redact_luhn_in_text(raw_event.message)
            safe_payload = redact_sensitive_obj(raw_event.payload)

            hash_material = json.dumps(
                {
                    "event_id": event_id,
                    "seq": seq,
                    "timestamp_utc": timestamp_utc,
                    "source_service": raw_event.source_service,
                    "event_type": raw_event.event_type,
                    "severity": raw_event.severity,
                    "message": safe_message,
                    "payload": safe_payload,
                    "correlation_id": raw_event.correlation_id,
                    "prev_hash": prev_hash,
                },
                sort_keys=True,
                ensure_ascii=False,
            )
            event_hash = hashlib.sha256(hash_material.encode("utf-8")).hexdigest()

            stored = StoredEvent(
                event_id=event_id,
                seq=seq,
                timestamp_utc=timestamp_utc,
                source_service=raw_event.source_service,
                event_type=raw_event.event_type,
                severity=raw_event.severity,
                message=safe_message,
                payload=safe_payload,
                correlation_id=raw_event.correlation_id,
                prev_hash=prev_hash,
                event_hash=event_hash,
            )

            with self.events_path.open("a", encoding="utf-8") as handle:
                handle.write(stored.model_dump_json() + "\n")

            alerts = evaluate_event(raw_event, stored, existing_events + [stored])
            if alerts:
                with self.alerts_path.open("a", encoding="utf-8") as handle:
                    for alert in alerts:
                        handle.write(alert.model_dump_json() + "\n")

            return stored, alerts
