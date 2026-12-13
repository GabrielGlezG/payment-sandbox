"""Payment Simulator — Merchant Checkout UI (Out-of-Scope PCI DSS) with isolated iframe, SRI, and CSP report-to."""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, Response

app = FastAPI(title="Payment Simulator — Merchant UI", version="2.0.0")

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _asset_with_sri(filename: str) -> tuple[bytes, str]:
    raw = (STATIC_DIR / filename).read_bytes()
    sri = "sha384-" + base64.b64encode(hashlib.sha384(raw).digest()).decode("ascii")
    return raw, sri


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "merchant-ui"}


@app.get("/static/checkout.js")
def checkout_js() -> Response:
    raw, _ = _asset_with_sri("checkout.js")
    return Response(
        content=raw,
        media_type="application/javascript",
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "public, max-age=300"},
    )


@app.get("/static/checkout.css")
def checkout_css() -> Response:
    raw, _ = _asset_with_sri("checkout.css")
    return Response(
        content=raw,
        media_type="text/css",
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "public, max-age=300"},
    )


@app.get("/", response_class=HTMLResponse)
def checkout_page() -> HTMLResponse:
    vault_origin = os.getenv("VAULT_PUBLIC_ORIGIN", "https://localhost:8443").rstrip("/")
    csp_report_url = os.getenv("CSP_REPORT_URL", "http://localhost:8004/csp-reports").strip()
    _, js_sri = _asset_with_sri("checkout.js")
    _, css_sri = _asset_with_sri("checkout.css")

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Payment Simulator — Portal de Pagos</title>
  <link rel="stylesheet" href="/static/checkout.css" integrity="{css_sri}" crossorigin="anonymous" />
</head>
<body data-vault-origin="{vault_origin}">
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <div class="brand-mark">PS</div>
        <div>
          <div class="brand-title">Payment Simulator</div>
          <div class="brand-sub">Portal de Pagos · Zona Out-of-Scope PCI DSS</div>
        </div>
      </div>
      <div class="sec-badges">
        <span class="badge badge-ok">WAF ModSecurity Activo</span>
        <span class="badge badge-ok">TLS 1.3 / mTLS CDE</span>
        <span class="badge badge-ok">Tokenización Aislada</span>
      </div>
    </div>
  </header>

  <main class="container">
    <div class="grid">
      <section class="card">
        <h2>
          <span>Resumen del Pedido</span>
          <span class="currency-switch">
            <button id="cur-clp" class="currency-btn active" type="button">CLP</button>
            <button id="cur-usd" class="currency-btn" type="button">USD</button>
          </span>
        </h2>
        <div id="item-list" class="item-list"></div>
        <div class="totals">
          <div class="total-line"><span>Subtotal</span><span id="subtotal">-</span></div>
          <div class="total-line"><span>IVA referencial (19%)</span><span id="tax">-</span></div>
          <div class="total-line total-grand"><span>Total</span><span id="grand-total">-</span></div>
        </div>
      </section>

      <section class="card">
        <h2>Datos del Pagador (CBPR+) &amp; Tarjeta</h2>
        <div class="form-grid">
          <div class="field-full">
            <label for="payer-name">Nombre completo</label>
            <input id="payer-name" type="text" value="Camila Soto" placeholder="Nombre del pagador" />
          </div>
          <div>
            <label for="town">Ciudad (&lt;TwnNm&gt;)</label>
            <input id="town" type="text" value="Santiago" placeholder="Santiago" />
          </div>
          <div>
            <label for="country">País ISO-2 (&lt;Ctry&gt;)</label>
            <input id="country" type="text" maxlength="2" value="CL" placeholder="CL" />
          </div>
        </div>

        <div class="iframe-wrap">
          <div class="iframe-label">
            <span>Iframe aislado · token-vault-hsm</span>
            <span>PAN/CVV nunca tocan merchant-ui</span>
          </div>
          <iframe
            id="vault-iframe"
            src="{vault_origin}/embed/card-form"
            sandbox="allow-scripts allow-same-origin allow-forms"
            title="Formulario seguro de tarjeta"
          ></iframe>
        </div>

        <div id="token-status" class="token-pill">Esperando tokenización segura en el iframe...</div>
        <button id="pay-btn" class="btn-pay" type="button" disabled>Pagar con token</button>
      </section>
    </div>

    <section id="receipt" class="receipt hidden" aria-live="polite"></section>
    <p class="footer-note">Protegido con SRI (SHA-384), CSP report-to hacia mini-siem (Req. 6.4.3 / 11.6.1) y segmentación estricta sin acceso a cde_net.</p>
  </main>

  <script src="/static/checkout.js" integrity="{js_sri}" crossorigin="anonymous"></script>
</body>
</html>"""

    csp = (
        f"default-src 'self'; script-src 'self'; style-src 'self'; "
        f"frame-src {vault_origin}; connect-src 'self'; "
        f"report-to csp; report-uri {csp_report_url}"
    )
    return HTMLResponse(
        content=html,
        headers={
            "Content-Security-Policy": csp,
            "Reporting-Endpoints": f'csp="{csp_report_url}"',
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        },
    )
