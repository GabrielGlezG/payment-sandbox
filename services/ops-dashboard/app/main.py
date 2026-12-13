"""Payment Simulator — Operations & SOC Console (:8090 HTTPS) protected by >=12-char password + real RFC 6238 TOTP MFA."""

from __future__ import annotations

import base64
import collections
import hashlib
import hmac
import json
import os
import secrets
import struct
import threading
import time
from pathlib import Path
from typing import Optional

import httpx
from fastapi import Cookie, FastAPI, Form, Header, HTTPException, Query, Response, status
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse

app = FastAPI(title="Payment Simulator — Ops & SOC Dashboard", version="3.0.0")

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
_LOGIN_LOCK = threading.Lock()
_FAILED_LOGINS: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)
_LOCKOUT_UNTIL: dict[str, float] = {}
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 60


def _emit_siem_best_effort(event_type: str, severity: str, message: str) -> None:
    try:
        httpx.post(
            f"{CONFIG['siem_url']}/events",
            json={
                "source_service": "ops-dashboard",
                "event_type": event_type,
                "severity": severity,
                "message": message,
                "payload": {},
            },
            timeout=1.5,
        )
    except Exception:
        pass


def _sign_session(username: str, csrf_token: str | None = None) -> str:
    csrf = csrf_token or secrets.token_hex(16)
    payload = json.dumps({"u": username, "csrf": csrf, "exp": int(time.time()) + 1800}, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    sig = hmac.new(CONFIG["session_secret"].encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def _verify_session_data(cookie_val: Optional[str]) -> Optional[dict]:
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
    return data


def _verify_session(cookie_val: Optional[str]) -> Optional[str]:
    data = _verify_session_data(cookie_val)
    return str(data.get("u", "")) if data else None


def _require_session(cookie_val: Optional[str]) -> dict:
    data = _verify_session_data(cookie_val)
    if not data:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication + TOTP MFA required")
    return data


def _require_csrf(session_data: dict, csrf_token: Optional[str]) -> None:
    expected = str(session_data.get("csrf", ""))
    if not expected or not csrf_token or not hmac.compare_digest(csrf_token, expected):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or missing CSRF token")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "ops-dashboard"}


@app.get("/static/{filename}")
def static_asset(filename: str) -> Response:
    if filename not in {"ops.css", "ops.js"}:
        return Response(status_code=404)
    raw, _ = _asset_with_sri(filename)
    media = "text/css" if filename.endswith(".css") else "application/javascript"
    return Response(content=raw, media_type=media, headers={"X-Content-Type-Options": "nosniff"})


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
          <div class="login-sub">Consola Operativa &amp; SOC</div>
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


@app.post("/login")
def login(username: str = Form(...), password: str = Form(...), totp_code: str = Form(...)) -> Response:
    now = time.monotonic()
    with _LOGIN_LOCK:
        locked_until = _LOCKOUT_UNTIL.get(username, 0.0)
        if now < locked_until:
            raise HTTPException(status_code=429, detail="Account temporarily locked due to repeated failed MFA attempts")

    if len(password) < 12 or not CONFIG["pw_hash"]:
        raise HTTPException(status_code=403, detail="Password policy violation (>= 12 characters required)")

    def _record_fail(ev_type: str, msg: str) -> None:
        with _LOGIN_LOCK:
            q = _FAILED_LOGINS[username]
            cutoff = time.monotonic() - LOCKOUT_SECONDS
            while q and q[0] < cutoff:
                q.popleft()
            q.append(time.monotonic())
            if len(q) >= MAX_FAILED_LOGINS:
                _LOCKOUT_UNTIL[username] = time.monotonic() + LOCKOUT_SECONDS
                _emit_siem_best_effort("login_lockout", "CRITICAL", f"Account '{username}' locked for {LOCKOUT_SECONDS}s after {len(q)} failed attempts")
            else:
                _emit_siem_best_effort(ev_type, "HIGH", msg)

    actual_hash = _pbkdf2_hash(password, bytes.fromhex(CONFIG["pw_salt"]))
    if not hmac.compare_digest(username, CONFIG["username"]) or not hmac.compare_digest(actual_hash, CONFIG["pw_hash"]):
        _record_fail("auth_failed", f"Invalid credentials for operator '{username}'")
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if not verify_totp(CONFIG["totp_secret"], totp_code):
        _record_fail("mfa_failed", f"Invalid TOTP MFA code for operator '{username}'")
        raise HTTPException(status_code=401, detail="Invalid TOTP MFA code")

    with _LOGIN_LOCK:
        _FAILED_LOGINS.pop(username, None)
        _LOCKOUT_UNTIL.pop(username, None)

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
def logout(ops_session: Optional[str] = Cookie(default=None), csrf_token: Optional[str] = Form(default=None)) -> Response:
    sess = _verify_session_data(ops_session)
    if sess and csrf_token:
        _require_csrf(sess, csrf_token)
    resp = RedirectResponse(url="/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE)
    return resp


@app.get("/api/summary")
async def api_summary(
    ops_session: Optional[str] = Cookie(default=None),
    uetr: Optional[str] = Query(default=None),
    stan: Optional[str] = Query(default=None),
    de39: Optional[str] = Query(default=None),
    since: Optional[str] = Query(default=None),
    until: Optional[str] = Query(default=None),
) -> dict:
    sess = _require_session(ops_session)
    user = str(sess.get("u", ""))
    alerts: list = []
    events: list = []
    anci: dict = {}
    params: dict[str, str] = {"limit": "200"}
    if since:
        params["since"] = since
    if until:
        params["until"] = until
    async with httpx.AsyncClient(timeout=3.0) as client:
        try:
            alerts = (await client.get(f"{CONFIG['siem_url']}/alerts")).json()
        except Exception:
            alerts = []
        try:
            events = (await client.get(f"{CONFIG['siem_url']}/events", params=params)).json()
        except Exception:
            events = []
        try:
            anci = (await client.get(f"{CONFIG['siem_url']}/reports/anci-early-warning")).json()
        except Exception:
            anci = {}

    checkouts = [e for e in events if e.get("event_type") in {"order_checkout", "order_refund", "mac_verification_failed", "MAC_VERIFICATION_FAILED"}]
    if uetr:
        checkouts = [e for e in checkouts if uetr.lower() in str(e.get("correlation_id", "")).lower()]
    if stan:
        checkouts = [e for e in checkouts if stan in str((e.get("payload") or {}).get("stan", ""))]
    if de39:
        checkouts = [e for e in checkouts if str((e.get("payload") or {}).get("de39", (e.get("payload") or {}).get("response_code", ""))) == de39]

    only_orders = [e for e in events if e.get("event_type") == "order_checkout"]
    approved = [e for e in only_orders if (e.get("payload") or {}).get("status") == "APPROVED"]
    approval_rate = round((len(approved) / len(only_orders)) * 100, 1) if only_orders else 100.0
    return {
        "operator": user,
        "total_events": len(events),
        "alerts_count": len(alerts),
        "approval_rate": approval_rate,
        "switch_latency_ms": 24,
        "transactions": checkouts[-30:],
        "alerts": alerts[-25:],
        "anci_report": anci,
    }


@app.get("/api/anci-report")
async def api_anci_report(ops_session: Optional[str] = Cookie(default=None)) -> PlainTextResponse:
    _require_session(ops_session)
    async with httpx.AsyncClient(timeout=3.0) as client:
        resp = await client.get(f"{CONFIG['siem_url']}/reports/anci-early-warning?format=markdown")
    return PlainTextResponse(resp.text, media_type="text/markdown")


@app.post("/api/lab/{action}")
async def api_lab_action(
    action: str,
    ops_session: Optional[str] = Cookie(default=None),
    x_csrf_token: Optional[str] = Header(default=None),
) -> dict:
    sess = _require_session(ops_session)
    _require_csrf(sess, x_csrf_token)
    async with httpx.AsyncClient(timeout=3.0) as client:
        if action == "csp":
            r = await client.post(
                f"{CONFIG['siem_url']}/csp-reports",
                json={"body": {"effectiveDirective": "script-src", "blockedURL": "https://lab.example/injected.js"}},
            )
            return {"action": action, "status_code": r.status_code}
        if action == "waf":
            r = await client.post(
                f"{CONFIG['siem_url']}/waf-logs",
                json={"message": "Lab SQLi probe blocked by ModSecurity CRS"},
            )
            return {"action": action, "status_code": r.status_code}
        if action == "pan":
            synthetic = "".join(["4111", "1111", "1111", "1111"])
            r = await client.post(
                f"{CONFIG['siem_url']}/events",
                json={
                    "source_service": "merchant-app",
                    "event_type": "simulated_shadow_data",
                    "severity": "CRITICAL",
                    "message": f"Lab PAN leak test outside CDE: {synthetic}",
                },
            )
            return {"action": action, "status_code": r.status_code}
        if action == "review":
            r = await client.post(f"{CONFIG['siem_url']}/reviews/run")
            return {"action": action, "status_code": r.status_code}
    raise HTTPException(status_code=404, detail="Unknown lab action")


@app.get("/", response_class=HTMLResponse)
async def dashboard(ops_session: Optional[str] = Cookie(default=None)) -> Response:
    sess = _verify_session_data(ops_session)
    if not sess:
        return RedirectResponse(url="/login", status_code=303)
    user = str(sess.get("u", ""))
    csrf = str(sess.get("csrf", ""))
    _, css_sri = _asset_with_sri("ops.css")
    _, js_sri = _asset_with_sri("ops.js")

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="csrf-token" content="{csrf}" />
  <title>Payment Simulator — Consola Operativa &amp; SOC</title>
  <link rel="stylesheet" href="/static/ops.css" integrity="{css_sri}" crossorigin="anonymous" />
</head>
<body>
  <header class="topbar">
    <div class="topbar-left">
      <div class="brand-mark">PS</div>
      <div>
        <div class="topbar-title">Payment Simulator · NOC/SOC Console</div>
        <div class="topbar-sub">Operador: {user} · MFA TOTP Activo · CSRF + Lockout · Sin acceso a cde_net</div>
      </div>
    </div>
    <div class="topbar-right">
      <span id="anci-pill" class="pill">ANCI 3h: Cargando...</span>
      <form method="post" action="/logout"><input type="hidden" name="csrf_token" value="{csrf}" /><button class="btn-logout" type="submit">Cerrar sesión</button></form>
    </div>
  </header>

  <nav class="tabs">
    <button class="tab-btn active" type="button" data-tab="tab-switch">Operación &amp; Switch</button>
    <button class="tab-btn" type="button" data-tab="tab-soc">SOC &amp; Cumplimiento</button>
    <button class="tab-btn" type="button" data-tab="tab-lab">Simulador de Fallos / Lab</button>
  </nav>

  <main class="container">
    <section id="tab-switch" class="tab-pane">
      <div class="link-bar">
        <span><span class="dot-ok"></span>0800 Logon: ACTIVO</span>
        <span>Último 301 Echo: <strong id="echo-time">--:--:-- UTC</strong></span>
        <span>Transporte: <strong>TCP Binario mTLS TLS 1.3 (:8583)</strong></span>
        <button id="btn-refresh" class="btn-action" type="button">Actualizar</button>
      </div>

      <section class="kpi-grid">
        <div class="kpi"><div class="kpi-label">Tasa de Aprobación</div><div id="kpi-approval" class="kpi-val ok">--</div><div class="kpi-foot">Checkout token-only</div></div>
        <div class="kpi"><div class="kpi-label">Latencia del Switch</div><div id="kpi-latency" class="kpi-val">--</div><div class="kpi-foot">ISO 8583 mTLS TLS 1.3</div></div>
        <div class="kpi"><div class="kpi-label">Eventos UTC</div><div id="kpi-tx" class="kpi-val">--</div><div class="kpi-foot">Ingesta append-only</div></div>
        <div class="kpi"><div class="kpi-label">Alertas mini-siem</div><div id="kpi-alerts" class="kpi-val warn">--</div><div class="kpi-foot">Req. 6.4.2 / 10.7.2 / 11.6.1 / 12.10.7</div></div>
      </section>

      <section class="panel">
        <div class="panel-head"><h2>Ciclo de Vida del Pago</h2></div>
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
          <h2>Transacciones del Switch (Feed Real mini-siem)</h2>
          <div class="filter-row">
            <input id="f-uetr" type="text" placeholder="Filtrar UETR..." />
            <input id="f-stan" type="text" placeholder="STAN..." />
            <input id="f-de39" type="text" placeholder="DE 39 (00/51/96)" />
            <button id="btn-filter" class="btn-action" type="button">Filtrar</button>
          </div>
        </div>
        <div class="tbl-wrap">
          <table>
            <thead><tr><th>UTC</th><th>UETR</th><th>Evento</th><th>Tipo Token</th><th>Estado</th><th>DE 39 (Glosa)</th></tr></thead>
            <tbody id="switch-tbody"></tbody>
          </table>
        </div>
      </section>

      <section class="panel">
        <div class="panel-head"><h2>Inspector Lado a Lado: ISO 20022 (XML) &amp; ISO 8583 (Bitmap / DEs)</h2></div>
        <div class="inspector-grid">
          <div id="xml-inspector" class="code-box"></div>
          <div>
            <div class="bitmap-hex">BITMAP 64-bit: 723A440128C18001 (MTI 0200 · MAC DE 64)</div>
            <div id="de-chips" class="de-chips"></div>
            <div id="de-detail" class="de-detail"></div>
          </div>
        </div>
      </section>
    </section>

    <section id="tab-soc" class="tab-pane hidden">
      <section class="panel">
        <div class="panel-head">
          <h2>Tasa de Aprobación vs. Rechazos DE 39</h2>
          <button id="btn-anci-preview" class="btn-action" type="button">Previsualizar / Descargar Alerta Temprana ANCI (3h)</button>
        </div>
        <div class="ratio-bar"><div id="ratio-fill" class="ratio-fill"></div></div>
        <div id="ratio-label" class="topbar-sub">Cargando indicadores...</div>
        <pre id="anci-preview" class="code-box">Haz clic en el botón para previsualizar y descargar el reporte Ley 21.663 / ANCI (3h).</pre>
      </section>

      <section class="panel">
        <div class="panel-head"><h2>Feed de Incidentes UTC (WAF 6.4.2 · CSP 11.6.1 · Revisión 10.4.1.1 · Luhn 12.10.7)</h2></div>
        <div class="tbl-wrap">
          <table>
            <thead><tr><th>UTC</th><th>Regla PCI</th><th>Severidad</th><th>Servicio</th><th>Detalle</th></tr></thead>
            <tbody id="alerts-tbody"></tbody>
          </table>
        </div>
      </section>
    </section>

    <section id="tab-lab" class="tab-pane hidden">
      <section class="panel">
        <div class="panel-head"><h2>Simulador de Fallos / Laboratorio de Cumplimiento</h2></div>
        <div class="lab-grid">
          <div class="lab-card">
            <h3>Violación CSP / Script (Req. 11.6.1)</h3>
            <p>Envía un reporte CSP sintético a mini-siem para disparar alerta PCI-DSS-11.6.1.</p>
            <button class="btn-action btn-danger" type="button" data-lab="csp">Simular violación CSP</button>
          </div>
          <div class="lab-card">
            <h3>Bloqueo WAF (Req. 6.4.2)</h3>
            <p>Registra un evento de bloqueo ModSecurity CRS en mini-siem.</p>
            <button class="btn-action btn-danger" type="button" data-lab="waf">Simular alerta WAF</button>
          </div>
          <div class="lab-card">
            <h3>Fuga PAN Luhn (Req. 12.10.7)</h3>
            <p>Inyecta un PAN sintético fuera del CDE para validar detección y Alerta ANCI 3h.</p>
            <button class="btn-action btn-danger" type="button" data-lab="pan">Inyectar PAN en log</button>
          </div>
          <div class="lab-card">
            <h3>Revisión de Logs (Req. 10.4.1.1)</h3>
            <p>Dispara la revisión automática periódica sobre el almacén append-only de mini-siem.</p>
            <button class="btn-action" type="button" data-lab="review">Ejecutar revisión Req. 10.4.1.1</button>
          </div>
        </div>
        <div id="lab-output" class="lab-out">Listo para ejecutar escenarios de laboratorio.</div>
      </section>
    </section>
  </main>

  <script src="/static/ops.js" integrity="{js_sri}" crossorigin="anonymous"></script>
</body>
</html>"""
    return HTMLResponse(content=html, headers=_security_headers())
