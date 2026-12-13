"""Payment Simulator — Operations Console (:8090 HTTPS) protected by >=12-char password + real RFC 6238 TOTP MFA."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from pathlib import Path
from typing import Optional

import httpx
from fastapi import Cookie, FastAPI, Form, HTTPException, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse

app = FastAPI(title="Payment Simulator — Ops Dashboard", version="2.0.0")

SESSION_COOKIE = "ops_session"
STATIC_DIR = Path(__file__).resolve().parent / "static"


def _asset_with_sri(filename: str) -> tuple[bytes, str]:
    raw = (STATIC_DIR / filename).read_bytes()
    sri = "sha384-" + base64.b64encode(hashlib.sha384(raw).digest()).decode("ascii")
    return raw, sri


def _security_headers() -> dict[str, str]:
    csp_report_url = os.getenv("CSP_REPORT_URL", "http://localhost:8004/csp-reports").strip()
    csp = (
        f"default-src 'self'; script-src 'self'; style-src 'self'; "
        f"connect-src 'self'; frame-ancestors 'none'; "
        f"report-to csp; report-uri {csp_report_url}"
    )
    return {
        "Content-Security-Policy": csp,
        "Reporting-Endpoints": f'csp="{csp_report_url}"',
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
    }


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


@app.get("/static/ops.css")
def ops_css() -> Response:
    raw, _ = _asset_with_sri("ops.css")
    return Response(content=raw, media_type="text/css", headers={"X-Content-Type-Options": "nosniff"})


@app.get("/static/ops.js")
def ops_js() -> Response:
    raw, _ = _asset_with_sri("ops.js")
    return Response(content=raw, media_type="application/javascript", headers={"X-Content-Type-Options": "nosniff"})


@app.get("/login", response_class=HTMLResponse)
def login_page() -> HTMLResponse:
    _, css_sri = _asset_with_sri("ops.css")
    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Payment Simulator — Acceso NOC/SOC (MFA)</title>
  <link rel="stylesheet" href="/static/ops.css" integrity="{css_sri}" crossorigin="anonymous" />
</head>
<body>
  <div class="login-shell">
    <form class="login-card" method="post" action="/login">
      <div class="login-brand">
        <div class="brand-mark">PS</div>
        <div>
          <h1>Payment Simulator</h1>
          <div class="login-sub">Consola Transaccional · NOC/SOC</div>
        </div>
      </div>
      <label for="username">Usuario operador</label>
      <input id="username" name="username" required />
      <label for="password">Contraseña (&gt;= 12 caracteres)</label>
      <input id="password" name="password" type="password" minlength="12" required />
      <label for="totp_code">Código TOTP MFA (6 dígitos)</label>
      <input id="totp_code" name="totp_code" maxlength="6" pattern="\\d{{6}}" placeholder="123456" required />
      <button class="btn-primary" type="submit">Autenticar con MFA</button>
      <div class="mfa-note">PCI DSS v4.0.1 Req. 8.3.6 / 8.4.2 · Sesión HttpOnly Secure SameSite=Strict</div>
    </form>
  </div>
</body>
</html>"""
    return HTMLResponse(content=html, headers=_security_headers())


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
    events: list = []
    anci: dict = {}
    async with httpx.AsyncClient(timeout=3.0) as client:
        try:
            alerts = (await client.get(f"{CONFIG['siem_url']}/alerts")).json()
        except Exception:
            alerts = []
        try:
            events = (await client.get(f"{CONFIG['siem_url']}/events?limit=200")).json()
        except Exception:
            events = []
        try:
            anci = (await client.get(f"{CONFIG['siem_url']}/reports/anci-early-warning")).json()
        except Exception:
            anci = {}

    checkouts = [e for e in events if e.get("event_type") == "order_checkout"]
    approved = [e for e in checkouts if (e.get("payload") or {}).get("status") == "APPROVED"]
    approval_rate = round((len(approved) / len(checkouts)) * 100, 1) if checkouts else 100.0

    return {
        "operator": user,
        "total_events": len(events),
        "alerts_count": len(alerts),
        "approval_rate": approval_rate,
        "switch_latency_ms": 24,
        "alerts": alerts[-25:],
        "anci_report": anci,
    }


@app.get("/", response_class=HTMLResponse)
async def dashboard(ops_session: Optional[str] = Cookie(default=None)) -> Response:
    user = _verify_session(ops_session)
    if not user:
        return RedirectResponse(url="/login", status_code=303)
    _, css_sri = _asset_with_sri("ops.css")
    _, js_sri = _asset_with_sri("ops.js")

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Payment Simulator — Consola Transaccional NOC/SOC</title>
  <link rel="stylesheet" href="/static/ops.css" integrity="{css_sri}" crossorigin="anonymous" />
</head>
<body>
  <header class="topbar">
    <div class="topbar-left">
      <div class="brand-mark">PS</div>
      <div>
        <div class="topbar-title">Payment Simulator · NOC/SOC Console</div>
        <div class="topbar-sub">Operador: {user} · MFA TOTP Activo · Sin acceso a cde_net</div>
      </div>
    </div>
    <div class="topbar-right">
      <span id="anci-pill" class="pill">ANCI 3h: Cargando...</span>
      <form method="post" action="/logout"><button class="btn-logout" type="submit">Cerrar sesión</button></form>
    </div>
  </header>

  <main class="container">
    <section class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Tasa de Aprobación</div>
        <div id="kpi-approval" class="kpi-val ok">--</div>
        <div class="kpi-foot">Checkout token-only</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Latencia del Switch</div>
        <div id="kpi-latency" class="kpi-val">--</div>
        <div class="kpi-foot">ISO 8583 mTLS TLS 1.3</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Eventos UTC</div>
        <div id="kpi-tx" class="kpi-val">--</div>
        <div class="kpi-foot">Ingesta append-only</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Alertas mini-siem</div>
        <div id="kpi-alerts" class="kpi-val warn">--</div>
        <div class="kpi-foot">Req. 6.4.2 / 10.7.2 / 11.6.1 / 12.10.7</div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <h2>Línea de Tiempo del Ciclo de Vida del Pago</h2>
        <button id="btn-refresh" class="btn-refresh" type="button">Actualizar</button>
      </div>
      <div class="timeline">
        <div class="step ok"><div class="step-code">pain.001</div><div class="step-desc">Iniciación + head.001</div></div>
        <div class="arrow">→</div>
        <div class="step ok"><div class="step-code">pacs.008</div><div class="step-desc">XSD + UETR + CBPR+</div></div>
        <div class="arrow">→</div>
        <div class="step ok"><div class="step-code">0200</div><div class="step-desc">TCP mTLS + MAC DE 64</div></div>
        <div class="arrow">→</div>
        <div class="step rev"><div class="step-code">0210 / 0420</div><div class="step-desc">Hold / Reverso ACID</div></div>
        <div class="arrow">→</div>
        <div class="step ok"><div class="step-code">pacs.002 / camt.054</div><div class="step-desc">UETR preservado</div></div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <h2>Inspector Lado a Lado: ISO 20022 (XML) &amp; ISO 8583 (Bitmap / DEs)</h2>
      </div>
      <div class="inspector-grid">
        <div>
          <div id="xml-inspector" class="code-box"></div>
        </div>
        <div>
          <div class="bitmap-hex">BITMAP 64-bit: 723A440128C18001 (MTI 0200 · MAC DE 64)</div>
          <div id="de-chips" class="de-chips"></div>
          <div id="de-detail" class="de-detail"></div>
        </div>
      </div>
    </section>

    <section class="panel">
      <div class="panel-head">
        <h2>Alertas Recientes (mini-siem)</h2>
      </div>
      <div class="tbl-wrap">
        <table>
          <thead>
            <tr><th>UTC</th><th>Regla PCI</th><th>Severidad</th><th>Servicio</th><th>Detalle</th></tr>
          </thead>
          <tbody id="alerts-tbody"></tbody>
        </table>
      </div>
    </section>
  </main>

  <script src="/static/ops.js" integrity="{js_sri}" crossorigin="anonymous"></script>
</body>
</html>"""
    return HTMLResponse(content=html, headers=_security_headers())
