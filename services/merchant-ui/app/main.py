"""Payment Simulator — Merchant UI (Out-of-Scope): Payer Checkout (/) & Merchant Portal (/merchant-portal)."""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, Response

app = FastAPI(title="Payment Simulator — Merchant UI", version="3.0.0")

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _asset_with_sri(filename: str) -> tuple[bytes, str]:
    raw = (STATIC_DIR / filename).read_bytes()
    sri = "sha384-" + base64.b64encode(hashlib.sha384(raw).digest()).decode("ascii")
    return raw, sri


def _security_headers(vault_origin: str) -> dict[str, str]:
    csp_report_url = os.getenv("CSP_REPORT_URL", "http://localhost:8004/csp-reports").strip()
    csp = (
        f"default-src 'self'; script-src 'self'; style-src 'self'; "
        f"frame-src {vault_origin}; connect-src 'self'; "
        f"report-to csp; report-uri {csp_report_url}"
    )
    return {
        "Content-Security-Policy": csp,
        "Reporting-Endpoints": f'csp="{csp_report_url}"',
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "merchant-ui"}


@app.get("/static/{filename}")
def static_asset(filename: str) -> Response:
    if filename not in {"checkout.css", "checkout.js", "merchant-portal.js"}:
        return Response(status_code=404)
    raw, _ = _asset_with_sri(filename)
    media = "text/css" if filename.endswith(".css") else "application/javascript"
    return Response(
        content=raw,
        media_type=media,
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "public, max-age=300"},
    )


@app.get("/", response_class=HTMLResponse)
def checkout_page() -> HTMLResponse:
    vault_origin = os.getenv("VAULT_PUBLIC_ORIGIN", "https://localhost:8443").rstrip("/")
    _, js_sri = _asset_with_sri("checkout.js")
    _, css_sri = _asset_with_sri("checkout.css")

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Payment Simulator — Finalizar Compra</title>
  <link rel="stylesheet" href="/static/checkout.css" integrity="{css_sri}" crossorigin="anonymous" />
</head>
<body data-vault-origin="{vault_origin}">
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <div class="brand-mark">PS</div>
        <div>
          <div class="brand-title">Payment Simulator</div>
          <div class="brand-sub">Finaliza tu compra de forma segura</div>
        </div>
      </div>
      <div class="nav-links">
        <span class="badge badge-ok">Compra protegida</span>
        <a class="nav-link" href="/merchant-portal">Portal Comercio</a>
      </div>
    </div>
  </header>

  <main class="container">
    <div class="grid">
      <section class="card">
        <h2>
          <span>Resumen de tu compra</span>
          <span class="currency-switch">
            <button id="cur-clp" class="currency-btn active" type="button">CLP</button>
            <button id="cur-usd" class="currency-btn" type="button">USD</button>
          </span>
        </h2>
        <div id="item-list" class="item-list"></div>
        <div class="totals">
          <div class="total-line"><span>Subtotal</span><span id="subtotal">-</span></div>
          <div class="total-line"><span>Impuestos (IVA 19%)</span><span id="tax">-</span></div>
          <div class="total-line total-grand"><span>Total a pagar</span><span id="grand-total">-</span></div>
        </div>
      </section>

      <section class="card">
        <h2>Dirección de facturación y pago</h2>
        <div class="form-grid">
          <div class="field-full">
            <label for="customer-select">Cuenta de cliente</label>
            <select id="customer-select">
              <option value="cust_camila">Camila Soto</option>
              <option value="cust_mateo">Mateo Rojas</option>
            </select>
          </div>
          <div class="field-full">
            <label for="payer-name">Nombre completo</label>
            <input id="payer-name" type="text" value="Camila Soto" placeholder="Nombre del titular" />
          </div>
          <div>
            <label for="town">Ciudad</label>
            <input id="town" type="text" value="Santiago" placeholder="Santiago" />
          </div>
          <div>
            <label for="country">País</label>
            <input id="country" type="text" maxlength="2" value="CL" placeholder="CL" />
          </div>
        </div>

        <div class="mode-tabs">
          <button id="mode-saved" class="mode-btn" type="button">Usar tarjeta guardada</button>
          <button id="mode-new" class="mode-btn active" type="button">Ingresar nueva tarjeta</button>
        </div>

        <div id="saved-section" class="hidden">
          <div id="saved-list" class="saved-list"></div>
        </div>

        <div id="new-card-section" class="iframe-wrap">
          <iframe
            id="vault-iframe"
            src="{vault_origin}/embed/card-form?customer_id=cust_camila"
            sandbox="allow-scripts allow-same-origin allow-forms"
            title="Formulario de tarjeta protegido"
          ></iframe>
        </div>

        <div id="card-status" class="card-ready">Completa los datos de tu tarjeta para continuar.</div>
        <button id="pay-btn" class="btn-pay" type="button" disabled>Pagar ahora</button>
      </section>
    </div>

    <section id="receipt" class="receipt hidden" aria-live="polite"></section>
    <p class="footer-note">Tus datos de tarjeta son procesados directamente por la pasarela bancaria segura.</p>
  </main>

  <script src="/static/checkout.js" integrity="{js_sri}" crossorigin="anonymous"></script>
</body>
</html>"""
    return HTMLResponse(content=html, headers=_security_headers(vault_origin))


@app.get("/merchant-portal", response_class=HTMLResponse)
def merchant_portal() -> HTMLResponse:
    vault_origin = os.getenv("VAULT_PUBLIC_ORIGIN", "https://localhost:8443").rstrip("/")
    _, js_sri = _asset_with_sri("merchant-portal.js")
    _, css_sri = _asset_with_sri("checkout.css")

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Payment Simulator — Portal Comercio</title>
  <link rel="stylesheet" href="/static/checkout.css" integrity="{css_sri}" crossorigin="anonymous" />
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <div class="brand-mark">PS</div>
        <div>
          <div class="brand-title">Payment Simulator · Portal Comercio</div>
          <div class="brand-sub">Ventas, tokens de referencia y estado de abonos</div>
        </div>
      </div>
      <div class="nav-links">
        <a class="nav-link" href="/">Checkout Cliente</a>
        <a class="nav-link active" href="/merchant-portal">Portal Comercio</a>
      </div>
    </div>
  </header>

  <main class="container">
    <section class="kpi-strip">
      <div class="kpi-box"><div class="kpi-k">Ventas registradas</div><div id="kpi-sales" class="kpi-v">0</div></div>
      <div class="kpi-box"><div class="kpi-k">Aprobadas</div><div id="kpi-approved" class="kpi-v">0</div></div>
      <div class="kpi-box"><div class="kpi-k">Estado de conciliación</div><div id="kpi-settled" class="kpi-v">Al día</div></div>
    </section>

    <section class="card">
      <h2>Historial de ventas y conciliación</h2>
      <div class="tbl-wrap">
        <table>
          <thead>
            <tr>
              <th>Fecha</th>
              <th>N° de Orden</th>
              <th>Estado</th>
              <th>Token de referencia</th>
              <th>Tarjeta</th>
              <th>Monto</th>
              <th>Comisión (2.9%) / Neto</th>
              <th>Conciliación / Abono</th>
              <th>Acción</th>
            </tr>
          </thead>
          <tbody id="orders-tbody"></tbody>
        </table>
      </div>
    </section>
  </main>

  <script src="/static/merchant-portal.js" integrity="{js_sri}" crossorigin="anonymous"></script>
</body>
</html>"""
    return HTMLResponse(content=html, headers=_security_headers(vault_origin))
