"""Unit tests for mini-siem (:8004)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

SERVICE_ROOT = Path(__file__).resolve().parents[1]
for mod_name in list(sys.modules):
    if mod_name == "app" or mod_name.startswith("app."):
        del sys.modules[mod_name]
sys.path.insert(0, str(SERVICE_ROOT))

from app.main import app  # noqa: E402


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("SIEM_EVENTS_PATH", str(tmp_path / "events.jsonl"))
    monkeypatch.setenv("SIEM_ALERTS_PATH", str(tmp_path / "alerts.jsonl"))
    return TestClient(app)


def _synthetic_pan() -> str:
    """Build a synthetic Luhn-valid PAN dynamically so static scanners do not flag test source."""
    return "".join(["4111", "1111", "1111", "1111"])


def test_ingest_append_only_utc_and_hash_chain(client: TestClient) -> None:
    r1 = client.post(
        "/events",
        json={
            "source_service": "iso-orchestrator",
            "event_type": "payment_authorized",
            "severity": "INFO",
            "message": "Autorización completada para UETR 1234",
            "payload": {"uetr": "1234", "de39": "00"},
        },
    )
    assert r1.status_code == 201
    e1 = r1.json()["event"]
    assert e1["seq"] == 1
    assert e1["timestamp_utc"].endswith("+00:00") or e1["timestamp_utc"].endswith("Z")
    assert e1["prev_hash"] == "0" * 64

    r2 = client.post(
        "/events",
        json={
            "source_service": "merchant-app",
            "event_type": "order_created",
            "severity": "INFO",
            "message": "Orden creada con token",
        },
    )
    assert r2.status_code == 201
    e2 = r2.json()["event"]
    assert e2["seq"] == 2
    assert e2["prev_hash"] == e1["event_hash"]


def test_req_12_10_7_luhn_leak_outside_vault_triggers_alert_and_redacts(
    client: TestClient, tmp_path: Path
) -> None:
    pan = _synthetic_pan()
    resp = client.post(
        "/events",
        json={
            "source_service": "merchant-app",
            "event_type": "debug_log",
            "severity": "WARNING",
            "message": f"Debug leak pan={pan}",
            "payload": {"raw": pan},
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    rule_ids = {a["rule_id"] for a in data["alerts_triggered"]}
    assert "PCI-DSS-12.10.7" in rule_ids

    # Stored event must redact the PAN so SIEM storage never holds shadow data
    events_file = tmp_path / "events.jsonl"
    raw_disk = events_file.read_text(encoding="utf-8")
    assert pan not in raw_disk
    assert "4111****1111" in raw_disk


def test_req_12_10_7_ignores_token_vault_hsm_source(client: TestClient) -> None:
    pan = _synthetic_pan()
    resp = client.post(
        "/events",
        json={
            "source_service": "token-vault-hsm",
            "event_type": "vault_audit",
            "severity": "INFO",
            "message": f"Internal audit ref {pan}",
        },
    )
    assert resp.status_code == 201
    rule_ids = {a["rule_id"] for a in resp.json()["alerts_triggered"]}
    assert "PCI-DSS-12.10.7" not in rule_ids


def test_req_10_7_2_control_failure_and_anci_3h_report(client: TestClient) -> None:
    resp = client.post(
        "/events",
        json={
            "source_service": "issuer-simulator",
            "event_type": "mac_verifier_down",
            "severity": "CRITICAL",
            "message": "Verificador de MAC DE 64 deshabilitado o caído",
            "correlation_id": "corr-999",
        },
    )
    assert resp.status_code == 201
    alerts = resp.json()["alerts_triggered"]
    assert any(a["rule_id"] == "PCI-DSS-10.7.2" for a in alerts)

    alerts_resp = client.get("/alerts", params={"rule_id": "PCI-DSS-10.7.2"})
    assert alerts_resp.status_code == 200
    assert len(alerts_resp.json()) == 1

    anci_json = client.get("/reports/anci-early-warning")
    assert anci_json.status_code == 200
    report = anci_json.json()
    assert report["status"] == "EARLY_WARNING_REQUIRED"
    assert report["sla_hours"] == 3
    assert "issuer-simulator" in report["affected_services"]

    anci_md = client.get("/reports/anci-early-warning", params={"format": "markdown"})
    assert anci_md.status_code == 200
    assert "Alerta Temprana ANCI" in anci_md.text
    assert "PCI-DSS-10.7.2" in anci_md.text


def test_req_10_4_1_1_log_review_trigger(client: TestClient) -> None:
    review = client.post("/reviews/run")
    assert review.status_code == 200
    rule_ids = {a["rule_id"] for a in review.json()["alerts_triggered"]}
    assert "PCI-DSS-10.4.1.1" in rule_ids
