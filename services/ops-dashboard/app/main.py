"""Operations Dashboard (:8090 HTTPS) protected by >=12-char password + real RFC 6238 TOTP MFA."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from typing import Optional

import httpx
from fastapi import Cookie, FastAPI, Form, HTTPException, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse

app = FastAPI(title="ops-dashboard", version="1.0.0")

SESSION_COOKIE = "ops_session"


def _pbkdf2_hash(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000).hex()


def _load_admin_config() -> dict[str, str]:
    username = os.getenv("OPS_ADMIN_USER", "admin").strip()
    raw_password = os.getenv("OPS_ADMIN_PASSWORD", os.getenv("VAULT_ADMIN_PASSWORD", "")).strip()
    if len(raw_password) < 12:
        raw_password = ""
    totp_secret = os.getenv("OPS_ADMIN_TOTP_SECRET", os.getenv("VAULT_ADMIN_TOTP_SECRET", "")).strip()
    session_secret = os.getenv("OPS_SESSION_SECRET", "").strip() or secrets.token_hex(32)
    salt = secrets.token_bytes(16)
    return {
        "username": username,
        "pw_salt": salt.hex(),
        "pw_hash": _pbkdf2_hash(raw_password, salt) if raw_password else "",
        "totp_secret": totp_secret,
        "session_secret": session_secret,
        "siem_url": os.getenv("MINI_SIEM_URL", "http://mini-siem:8004").rstrip("/"),
    }


CONFIG = _load_admin_config()


def generate_totp(secret_b32: str, for_time: Optional[int] = None, step: int = 30, digits: int = 6) -> str:
    normalized = secret_b32.strip().upper()
    padding = "=" * ((8 - len(normalized) % 8) % 8)
    key = base64.b32decode(normalized + padding, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def verify_totp(secret_b32: str, code: str, window: int = 1, step: int = 30) -> bool:
    if not secret_b32 or not code or not code.isdigit() or len(code) != 6:
        return False
    now = int(time.time())
    for offset in range(-window, window + 1):
        if hmac.compare_digest(code, generate_totp(secret_b32, for_time=now + offset * step, step=step)):
            return True
    return False


def _sign_session(username: str) -> str:
    payload = json.dumps({"u": username, "exp": int(time.time()) + 1800}, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    sig = hmac.new(CONFIG["session_secret"].encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def _verify_session(cookie_val: Optional[str]) -> Optional[str]:
    if not cookie_val or "." not in cookie_val:
        return None
    b64, sig = cookie_val.split(".", 1)
    expected = hmac.new(CONFIG["session_secret"].encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    padded = b64 + "=" * ((4 - len(b64) % 4) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception:
        return None
    if int(data.get("exp", 0)) < int(time.time()):
        return None
    return str(data.get("u", ""))


def _require_session(cookie_val: Optional[str]) -> str:
    user = _verify_session(cookie_val)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication + TOTP MFA required")
    return user


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "ops-dashboard"}


@app.get("/login", response_class=HTMLResponse)
def login_page() -> HTMLResponse:
    return HTMLResponse(
        """<!DOCTYPE html>
<html lang="es">
<head><meta charset="UTF-8"><title>Ops Dashboard — Login MFA</title>
<style>
  body { font-family: system-ui, sans-serif; background: #020617; color: #f8fafc; display:flex; align-items:center; justify-content:center; height:100vh; margin:0; }
  form { background:#0f172a; padding:28px; border-radius:12px; border:1px solid #1e293b; width:340px; }
  h1 { font-size:18px; margin:0 0 12px; }
  label { display:block; font-size:12px; color:#94a3b8; margin-top:10px; }
  input { width:100%; box-sizing:border-box; padding:8px; margin-top:4px; border-radius:6px; border:1px solid #334155; background:#1e293b; color:#fff; }
  button { margin-top:16px; width:100%; padding:10px; border:none; border-radius:6px; background:#2563eb; color:#fff; font-weight:600; cursor:pointer; }
</style></head>
<body>
  <form method="post" action="/login">
    <h1>Ops Dashboard (Req. 8.3.6 / 8.4.2)</h1>
    <label>Usuario</label><input name="username" required />
    <label>Contraseña (&gt;= 12 caracteres)</label><input name="password" type="password" minlength="12" required />
    <label>Código TOTP MFA (6 dígitos)</label><input name="totp_code" maxlength="6" pattern="\\d{6}" required />
    <button type="submit">Ingresar</button>
  </form>
</body></html>"""
    )


@app.post("/login")
def login(
    username: str = Form(...),
    password: str = Form(...),
    totp_code: str = Form(...),
) -> Response:
    if len(password) < 12 or not CONFIG["pw_hash"]:
        raise HTTPException(status_code=403, detail="Password policy violation (>= 12 characters required)")
    actual_hash = _pbkdf2_hash(password, bytes.fromhex(CONFIG["pw_salt"]))
    if not hmac.compare_digest(username, CONFIG["username"]) or not hmac.compare_digest(actual_hash, CONFIG["pw_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if not verify_totp(CONFIG["totp_secret"], totp_code):
        raise HTTPException(status_code=401, detail="Invalid TOTP MFA code")

    resp = RedirectResponse(url="/", status_code=303)
    resp.set_cookie(
        key=SESSION_COOKIE,
        value=_sign_session(username),
        httponly=True,
        secure=True,
        samesite="strict",
        max_age=1800,
    )
    return resp


@app.post("/logout")
def logout() -> Response:
    resp = RedirectResponse(url="/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE)
    return resp


@app.get("/api/summary")
async def api_summary(ops_session: Optional[str] = Cookie(default=None)) -> dict:
    user = _require_session(ops_session)
    alerts: list = []
    anci: dict = {}
    async with httpx.AsyncClient(timeout=3.0) as client:
        try:
            alerts = (await client.get(f"{CONFIG['siem_url']}/alerts")).json()
        except Exception:
            alerts = []
        try:
            anci = (await client.get(f"{CONFIG['siem_url']}/reports/anci-early-warning")).json()
        except Exception:
            anci = {}
    return {
        "operator": user,
        "alerts_count": len(alerts),
        "alerts": alerts[-20:],
        "anci_report": anci,
    }


@app.get("/", response_class=HTMLResponse)
async def dashboard(ops_session: Optional[str] = Cookie(default=None)) -> Response:
    user = _verify_session(ops_session)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    data = await api_summary(ops_session=ops_session)
    return HTMLResponse(
        f"""<!DOCTYPE html>
<html lang="es">
<head><meta charset="UTF-8"><title>Ops Dashboard</title>
<style>
  body {{ font-family: system-ui, sans-serif; background:#020617; color:#f8fafc; margin:0; padding:24px; }}
  .bar {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:20px; }}
  pre {{ background:#0f172a; padding:16px; border-radius:10px; border:1px solid #1e293b; overflow:auto; font-size:12px; color:#bae6fd; }}
  button {{ padding:8px 14px; border:none; border-radius:6px; background:#dc2626; color:#fff; cursor:pointer; }}
</style></head>
<body>
  <div class="bar">
    <h1>Ops Dashboard — Operador: {user} (MFA activo)</h1>
    <form method="post" action="/logout"><button type="submit">Cerrar sesión</button></form>
  </div>
  <h2>Alertas PCI DSS &amp; Reporte ANCI 3h</h2>
  <pre>{json.dumps(data, indent=2, ensure_ascii=False)}</pre>
</body></html>"""
    )
