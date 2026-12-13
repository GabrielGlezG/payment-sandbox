"""Merchant Checkout UI (Out-of-Scope PCI DSS) with isolated vault iframe, SRI, and CSP report-to."""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, Response

app = FastAPI(title="merchant-ui", version="1.0.0")

STATIC_DIR = Path(__file__).resolve().parent / "static"


def _checkout_js_with_sri() -> tuple[bytes, str]:
    js_bytes = (STATIC_DIR / "checkout.js").read_bytes()
    sri = "sha384-" + base64.b64encode(hashlib.sha384(js_bytes).digest()).decode("ascii")
    return js_bytes, sri


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "merchant-ui"}


@app.get("/static/checkout.js")
def checkout_js() -> Response:
    js_bytes, _ = _checkout_js_with_sri()
    return Response(
        content=js_bytes,
        media_type="application/javascript",
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "public, max-age=300"},
    )


@app.get("/", response_class=HTMLResponse)
def checkout_page() -> HTMLResponse:
    vault_origin = os.getenv("VAULT_PUBLIC_ORIGIN", "https://localhost:8443").rstrip("/")
    csp_report_url = os.getenv("CSP_REPORT_URL", "http://localhost:8004/csp-reports").strip()
    _, js_sri = _checkout_js_with_sri()

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <title>Payment Sandbox — Checkout Seguro</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #020617; color: #f8fafc; margin: 0; padding: 32px; display: flex; justify-content: center; }}
    .card {{ width: 100%; max-width: 480px; background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 24px; box-shadow: 0 20px 50px rgba(0,0,0,0.4); }}
    h1 {{ font-size: 20px; margin: 0 0 6px; }}
    p.sub {{ font-size: 13px; color: #94a3b8; margin: 0 0 16px; }}
    iframe {{ width: 100%; height: 260px; border: 1px solid #334155; border-radius: 8px; background: #0f172a; }}
    label {{ display: block; font-size: 12px; margin-top: 12px; color: #cbd5e1; }}
    input {{ width: 100%; box-sizing: border-box; padding: 8px; margin-top: 4px; border-radius: 6px; border: 1px solid #334155; background: #1e293b; color: #f8fafc; }}
    button {{ margin-top: 16px; width: 100%; padding: 10px; border: none; border-radius: 6px; background: #16a34a; color: #fff; font-weight: 600; cursor: pointer; }}
    button:disabled {{ background: #334155; cursor: not-allowed; }}
    pre {{ background: #020617; padding: 12px; border-radius: 8px; font-size: 12px; overflow-x: auto; color: #86efac; margin-top: 16px; }}
  </style>
</head>
<body data-vault-origin="{vault_origin}">
  <div class="card">
    <h1>Checkout Comercio (Out-of-Scope)</h1>
    <p class="sub">La captura de tarjeta corre en un <strong>iframe aislado</strong> de <code>token-vault-hsm</code>. Este sitio solo recibe un token <code>tok_v1_*</code>.</p>
    <iframe
      id="vault-iframe"
      src="{vault_origin}/embed/card-form"
      sandbox="allow-scripts allow-same-origin allow-forms"
      title="Formulario seguro de tarjeta"
    ></iframe>
    <label for="amount">Monto (USD)</label>
    <input id="amount" type="number" step="0.01" min="1" value="49.90" />
    <label for="town">Ciudad (TwnNm)</label>
    <input id="town" type="text" value="Santiago" />
    <label for="country">País ISO 2 (Ctry)</label>
    <input id="country" type="text" maxlength="2" value="CL" />
    <button id="pay-btn" type="button" disabled>Pagar con token</button>
    <pre id="result">Esperando tokenización en iframe...</pre>
  </div>
  <script src="/static/checkout.js" integrity="{js_sri}" crossorigin="anonymous"></script>
</body>
</html>"""

    csp = (
        f"default-src 'self'; script-src 'self'; style-src 'unsafe-inline'; "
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
