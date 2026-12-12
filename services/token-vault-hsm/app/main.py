"""FastAPI application for token-vault-hsm (HTTPS/TLS :8443)."""

from __future__ import annotations

import hmac
import logging
from datetime import datetime, timezone
from typing import Literal, Optional

import httpx
from fastapi import FastAPI, Header, HTTPException, Request, status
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


class TokenizeResponse(BaseModel):
    token: str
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
    hsm = SimulatedHSM(cfg.kek_bytes)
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
        # CVV is intentionally discarded and never stored or logged.
        try:
            result = vault.tokenize(pan=req.pan, exp_month=req.exp_month, exp_year=req.exp_year)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        logger.info("Tokenized card ending in %s -> %s", result["last4"], result["token"])
        return TokenizeResponse(**result)

    @app.post("/detokenize", response_model=DetokenizeResponse)
    def detokenize(
        req: DetokenizeRequest,
        request: Request,
        authorization: Optional[str] = Header(default=None),
        x_service_token: Optional[str] = Header(default=None),
        x_service_name: Optional[str] = Header(default=None),
    ) -> DetokenizeResponse:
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
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Token not found") from exc

        logger.info("Detokenized %s for %s", req.token, cfg.allowed_detokenize_caller)
        return DetokenizeResponse(**record)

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


app = create_app()
