"""FastAPI application for token-vault-hsm (HTTPS/TLS :8443)."""

from __future__ import annotations

import base64
import collections
import hashlib
import hmac
import logging
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

import httpx
from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from app.config import VaultConfig
from app.hsm import SimulatedHSM
from app.security import PanRedactingFilter, verify_password, verify_totp
from app.tr31 import TR31Error
from app.vault import CardDataVault


logger = logging.getLogger("token-vault-hsm")
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)sZ %(levelname)s %(name)s %(message)s"))
    logger.addHandler(handler)
logger.setLevel(logging.INFO)
logger.addFilter(PanRedactingFilter())


class TokenizeRequest(BaseModel):
    pan: str = Field(..., min_length=13, max_length=19)
    exp_month: Optional[str] = Field(default=None, max_length=2)
    exp_year: Optional[str] = Field(default=None, max_length=4)
    cvv: Optional[str] = Field(default=None, max_length=4)
    save_card: bool = False
    token_type: Optional[Literal["single_use", "multi_use"]] = None
    customer_id: Optional[str] = Field(default=None, max_length=64)
    brand: Optional[str] = Field(default=None, max_length=24)


class TokenizeResponse(BaseModel):
    token: str
    token_type: str = "single_use"
    customer_id: Optional[str] = None
    brand: Optional[str] = None
    last4: str
    exp_month: Optional[str] = None
    exp_year: Optional[str] = None


class DetokenizeRequest(BaseModel):
    token: str = Field(..., pattern=r"^tok_v1_[0-9a-f]{24}$")


class DetokenizeResponse(BaseModel):
    token: str
    pan: str
    last4: str
    exp_month: Optional[str] = None
    exp_year: Optional[str] = None


class MacSignRequest(BaseModel):
    payload_hex: Optional[str] = None
    payload: Optional[str] = None
    mac_type: Literal["DE64", "DE128"] = "DE64"


class MacVerifyRequest(BaseModel):
    payload_hex: Optional[str] = None
    payload: Optional[str] = None
    mac: Optional[str] = Field(default=None, min_length=8, max_length=64)
    mac_hex: Optional[str] = Field(default=None, min_length=8, max_length=64)
    mac_type: Literal["DE64", "DE128"] = "DE64"


class PinBlockRequest(BaseModel):
    action: Literal["generate", "verify"]
    pan: Optional[str] = Field(default=None, min_length=13, max_length=19)
    token: Optional[str] = Field(default=None, pattern=r"^tok_v1_[0-9a-f]{24}$")
    pin: Optional[str] = Field(default=None, min_length=4, max_length=12)
    pin_block: Optional[str] = None
    expected_pvv: Optional[str] = None


class AdminAuthRequest(BaseModel):
    password: str
    totp_code: str = Field(..., min_length=6, max_length=6)


class AdminImportTR31Request(AdminAuthRequest):
    key_id: str = Field(..., min_length=2, max_length=32)
    tr31_block: str = Field(..., min_length=32)


class _SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter to protect /tokenize and /detokenize."""

    def __init__(self, max_requests: int, window_seconds: int = 60) -> None:
        self._max = max_requests
        self._window = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            q = self._buckets[key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self._max:
                return False
            q.append(now)
            return True


_TOKENIZE_LIMITER = _SlidingWindowRateLimiter(int(os.getenv("VAULT_TOKENIZE_RPM", "120")), 60)
_DETOKENIZE_LIMITER = _SlidingWindowRateLimiter(int(os.getenv("VAULT_DETOKENIZE_RPM", "240")), 60)


class TokenRevokeRequest(BaseModel):
    customer_id: Optional[str] = Field(default=None, max_length=64)


def _extract_payload_bytes(payload_hex: Optional[str], payload: Optional[str]) -> bytes:
    if payload_hex is not None:
        try:
            return bytes.fromhex(payload_hex)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid payload_hex") from exc
    if payload is not None:
        return payload.encode("utf-8")
    raise HTTPException(status_code=400, detail="Either payload_hex or payload is required")


def _emit_siem_event(siem_url: str, event_type: str, severity: str, detail: str) -> None:
    if not siem_url:
        return
    try:
        httpx.post(
            f"{siem_url.rstrip('/')}/events",
            json={
                "source_service": "token-vault-hsm",
                "event_type": event_type,
                "severity": severity,
                "message": detail,
                "payload": {},
            },
            timeout=1.5,
        )
    except Exception:
        logger.warning("Failed to deliver audit event %s to mini-siem", event_type)


def _require_admin_mfa(config: VaultConfig, auth: AdminAuthRequest) -> None:
    if len(auth.password) < 12:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin password must be at least 12 characters",
        )
    if not verify_password(auth.password, config.admin_password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid admin credentials",
        )
    if not verify_totp(config.admin_totp_secret_b32, auth.totp_code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid TOTP MFA code",
        )


def create_app(config: Optional[VaultConfig] = None) -> FastAPI:
    cfg = config or VaultConfig.from_env()
    hsm = SimulatedHSM(cfg.kek_bytes, db_path=cfg.vault_db_path)
    vault = CardDataVault(hsm=hsm, token_hmac_key=cfg.token_hmac_key, db_path=cfg.vault_db_path)

    app = FastAPI(title="token-vault-hsm", version="1.0.0")
    app.state.config = cfg
    app.state.hsm = hsm
    app.state.vault = vault

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "service": "token-vault-hsm"}

    @app.post("/tokenize", response_model=TokenizeResponse)
    def tokenize(req: TokenizeRequest) -> TokenizeResponse:
        # CVV is intentionally discarded in volatile memory and never stored or logged (Req. 3.3.1.2).
        effective_type = "multi_use" if (req.save_card or req.token_type == "multi_use") else "single_use"
        try:
            result = vault.tokenize(
                pan=req.pan,
                exp_month=req.exp_month,
                exp_year=req.exp_year,
                token_type=effective_type,
                customer_id=req.customer_id,
                brand=req.brand,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        logger.info("Tokenized card ending in %s type=%s -> %s", result["last4"], result["token_type"], result["token"])
        return TokenizeResponse(**result)

    @app.post("/detokenize", response_model=DetokenizeResponse)
    def detokenize(
        req: DetokenizeRequest,
        request: Request,
        authorization: Optional[str] = Header(default=None),
        x_service_token: Optional[str] = Header(default=None),
        x_service_name: Optional[str] = Header(default=None),
    ) -> DetokenizeResponse:
        caller_key = request.client.host if request.client else "unknown"
        if not _DETOKENIZE_LIMITER.allow(caller_key):
            _emit_siem_event(cfg.siem_url, "DETOKENIZE_RATE_LIMIT_EXCEEDED", "HIGH", f"Rate limit exceeded for detokenize from {caller_key}")
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")
        token_candidate = x_service_token or ""
        if not token_candidate and authorization and authorization.lower().startswith("bearer "):
            token_candidate = authorization[7:].strip()

        if not token_candidate or not hmac.compare_digest(
            token_candidate, cfg.detokenize_service_token
        ):
            _emit_siem_event(
                cfg.siem_url,
                "UNAUTHORIZED_DETOKENIZE_ATTEMPT",
                "HIGH",
                f"Unauthorized detokenize attempt from {request.client.host if request.client else 'unknown'}",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Detokenization restricted to iso-orchestrator",
            )

        if x_service_name is not None and not hmac.compare_digest(
            x_service_name.strip(), cfg.allowed_detokenize_caller
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Caller service not authorized for detokenize",
            )

        try:
            record = vault.detokenize(req.token)
        except PermissionError as exc:
            _emit_siem_event(cfg.siem_url, "REVOKED_TOKEN_ATTEMPT", "HIGH", f"Attempt to detokenize revoked token {req.token}")
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Token not found") from exc

        logger.info("Detokenized %s for %s", req.token, cfg.allowed_detokenize_caller)
        return DetokenizeResponse(**record)

    @app.post("/tokens/{token}/revoke")
    def revoke_token(
        token: str,
        body: Optional[TokenRevokeRequest] = None,
        authorization: Optional[str] = Header(default=None),
        x_service_token: Optional[str] = Header(default=None),
    ) -> dict:
        token_candidate = x_service_token or ""
        if not token_candidate and authorization and authorization.lower().startswith("bearer "):
            token_candidate = authorization[7:].strip()
        if not token_candidate or not hmac.compare_digest(token_candidate, cfg.detokenize_service_token):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Revocation restricted to iso-orchestrator")
        revoked = vault.revoke(token, customer_id=body.customer_id if body else None)
        if not revoked:
            raise HTTPException(status_code=404, detail="Token not found")
        _emit_siem_event(cfg.siem_url, "TOKEN_REVOKED", "INFO", f"Revoked token {token}")
        return {"status": "revoked", "token": token}

    @app.post("/hsm/mac/sign")
    def hsm_mac_sign(req: MacSignRequest) -> dict:
        data = _extract_payload_bytes(req.payload_hex, req.payload)
        mac_hex, key_id = hsm.sign_mac(data, mac_type=req.mac_type)
        return {
            "mac": mac_hex,
            "mac_hex": mac_hex,
            "mac_type": req.mac_type,
            "key_id": key_id,
            "algorithm": "HMAC-SHA256-64",
        }

    @app.post("/hsm/mac/verify")
    def hsm_mac_verify(req: MacVerifyRequest) -> dict:
        data = _extract_payload_bytes(req.payload_hex, req.payload)
        mac_value = req.mac or req.mac_hex
        if not mac_value:
            raise HTTPException(status_code=422, detail="Either mac or mac_hex is required")
        valid = hsm.verify_mac(data, mac_value, mac_type=req.mac_type)
        if not valid:
            _emit_siem_event(
                cfg.siem_url,
                "MAC_VERIFICATION_FAILED",
                "CRITICAL",
                f"MAC verification failed for {req.mac_type}",
            )
        return {"valid": valid, "mac_type": req.mac_type}

    @app.post("/hsm/pinblock")
    def hsm_pinblock(req: PinBlockRequest) -> dict:
        pan = req.pan
        if not pan and req.token:
            try:
                pan = vault.detokenize(req.token)["pan"]
            except KeyError as exc:
                raise HTTPException(status_code=404, detail="Token not found") from exc
        if not pan:
            raise HTTPException(status_code=400, detail="Either pan or token is required")

        if req.action == "generate":
            if not req.pin:
                raise HTTPException(status_code=400, detail="pin is required for generate")
            try:
                return hsm.generate_pin_block(req.pin, pan)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc

        if not req.pin_block:
            raise HTTPException(status_code=400, detail="pin_block is required for verify")
        valid = hsm.verify_pin_block(
            req.pin_block, pan, expected_pvv=req.expected_pvv, pin=req.pin
        )
        return {"valid": valid}

    @app.post("/admin/keys/status")
    def admin_keys_status(auth: AdminAuthRequest) -> dict:
        _require_admin_mfa(cfg, auth)
        return hsm.get_status()

    @app.post("/admin/keys/rotate-dek")
    def admin_rotate_dek(auth: AdminAuthRequest) -> dict:
        _require_admin_mfa(cfg, auth)
        rotated = hsm.rotate_dek()
        logger.info("Rotated DEK to %s (version %s)", rotated["key_id"], rotated["key_version"])
        return rotated

    @app.post("/admin/keys/import-tr31")
    def admin_import_tr31(req: AdminImportTR31Request) -> dict:
        _require_admin_mfa(cfg, req)
        try:
            imported = hsm.import_tr31_block(req.key_id, req.tr31_block)
        except TR31Error as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        logger.info("Imported TR-31 key %s usage=%s", imported["key_id"], imported["key_usage"])
        return imported

    return app


def _load_static_sri(filename: str) -> tuple[bytes, str]:
    asset_path = Path(__file__).resolve().parent / "static" / filename
    raw = asset_path.read_bytes()
    sri = "sha384-" + base64.b64encode(hashlib.sha384(raw).digest()).decode("ascii")
    return raw, sri


def create_public_app(config: Optional[VaultConfig] = None) -> FastAPI:
    """Public HTTPS app (:8443) exposing ONLY /health, isolated /embed/* iframe, and /tokenize."""
    cfg = config or VaultConfig.from_env()
    hsm = SimulatedHSM(cfg.kek_bytes, db_path=cfg.vault_db_path)
    vault = CardDataVault(hsm=hsm, token_hmac_key=cfg.token_hmac_key, db_path=cfg.vault_db_path)

    parent_origin = os.getenv("EMBED_PARENT_ORIGIN", "https://localhost:8445").strip()
    csp_report_url = os.getenv("CSP_REPORT_URL", "http://localhost:8004/csp-reports").strip()
    js_bytes, js_sri = _load_static_sri("card-form.js")
    css_bytes, css_sri = _load_static_sri("card-form.css")

    pub = FastAPI(title="token-vault-hsm-public", version="1.0.0")
    pub.state.config = cfg
    pub.state.hsm = hsm
    pub.state.vault = vault

    @pub.get("/health")
    def health() -> dict:
        return {"status": "ok", "service": "token-vault-hsm", "listener": "public"}

    @pub.post("/tokenize", response_model=TokenizeResponse)
    def tokenize(req: TokenizeRequest, request: Request) -> TokenizeResponse:
        client_ip = request.client.host if request.client else "unknown"
        if not _TOKENIZE_LIMITER.allow(client_ip):
            _emit_siem_event(cfg.siem_url, "TOKENIZE_RATE_LIMIT_EXCEEDED", "HIGH", f"Rate limit exceeded for tokenize from {client_ip}")
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")
        # CVV is intentionally discarded in volatile memory and never stored or logged (Req. 3.3.1.2).
        effective_type = "multi_use" if (req.save_card or req.token_type == "multi_use") else "single_use"
        try:
            result = vault.tokenize(
                pan=req.pan,
                exp_month=req.exp_month,
                exp_year=req.exp_year,
                token_type=effective_type,
                customer_id=req.customer_id,
                brand=req.brand,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        logger.info("Tokenized card ending in %s type=%s -> %s", result["last4"], result["token_type"], result["token"])
        return TokenizeResponse(**result)

    @pub.get("/embed/card-form.js")
    def embed_card_form_js() -> Response:
        return Response(
            content=js_bytes,
            media_type="application/javascript",
            headers={
                "Cache-Control": "public, max-age=300",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @pub.get("/embed/card-form.css")
    def embed_card_form_css() -> Response:
        return Response(
            content=css_bytes,
            media_type="text/css",
            headers={
                "Cache-Control": "public, max-age=300",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @pub.get("/embed/card-form", response_class=HTMLResponse)
    def embed_card_form() -> HTMLResponse:
        html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <title>Pago seguro</title>
  <link rel="stylesheet" href="/embed/card-form.css" integrity="{css_sri}" crossorigin="anonymous" />
</head>
<body data-parent-origin="{parent_origin}">
  <div class="head-row">
    <span id="card-brand" class="brand-pill">TARJETA</span>
    <span class="seal">Pago seguro</span>
  </div>
  <form id="card-form" autocomplete="off">
    <label for="pan">Número de tarjeta</label>
    <input id="pan" name="pan" inputmode="numeric" maxlength="23" placeholder="4444 4444 4444 4444" required />
    <div class="row">
      <div>
        <label for="expiry">Vencimiento (MM/AA)</label>
        <input id="expiry" name="expiry" inputmode="numeric" maxlength="5" placeholder="12/30" required />
      </div>
      <div>
        <label for="cvv">Código de seguridad</label>
        <input id="cvv" name="cvv" type="password" inputmode="numeric" maxlength="4" placeholder="•••" required />
      </div>
    </div>
    <label class="save-row" for="save_card">
      <input id="save_card" name="save_card" type="checkbox" />
      <span>Guardar tarjeta para futuras compras</span>
    </label>
    <button type="submit">Confirmar tarjeta</button>
    <div id="status" role="status"></div>
  </form>
  <script src="/embed/card-form.js" integrity="{js_sri}" crossorigin="anonymous"></script>
</body>
</html>"""
        csp = (
            f"default-src 'self'; script-src 'self'; style-src 'self'; "
            f"connect-src 'self'; frame-ancestors {parent_origin}; "
            f"report-to csp; report-uri {csp_report_url}"
        )
        return HTMLResponse(
            content=html,
            headers={
                "Content-Security-Policy": csp,
                "Reporting-Endpoints": f'csp="{csp_report_url}"',
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
        )

    return pub


app = create_app()
public_app = create_public_app()
