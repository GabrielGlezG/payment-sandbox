# Payment Simulator

Ecosistema de simulación de pagos de extremo a extremo diseñado bajo segmentación estricta **PCI DSS v4.0.1**, mensajería **ISO 20022 (CBPR+)** validada contra XSD oficiales, protocolo binario **ISO 8583** sobre TCP/TLS, bóveda criptográfica **HSM/TR-31**, **WAF ModSecurity OWASP CRS** y monitoreo **SOC/SIEM** orientado a alertas tempranas (**Ley 21.663 / ANCI**).

> **Aviso:** Este repositorio es un **sandbox educativo / de portafolio** y no está destinado a procesar pagos ni datos reales de tarjetas en producción. Los esquemas `.xsd` de ISO 20022 incluidos son referencias públicas.

---

## Arquitectura y Segmentación de Red

El stack corre sobre 10 contenedores Docker distribuidos en tres redes aisladas:

- **`out_of_scope_net`**: zona comercial fuera de alcance PCI (`waf`, `merchant-ui`, `merchant-app`, `ops-dashboard`, `mini-siem`). No tiene acceso a `cde_net` ni a llaves/descifrado.
- **`cde_net` (`internal: true`, `172.28.0.0/24`)**: entorno de datos de tarjeta aislado (`token-vault-hsm` en `172.28.0.10:8444`, `iso-orchestrator`, `issuer-simulator`, `issuer-db`).
- **`siem_ingest_net` (`internal: true`)**: bus interno de telemetría de solo escritura hacia `mini-siem` (incluye `waf-shipper`).

```mermaid
flowchart LR
  subgraph Client["Actores externos"]
    Buyer["Pagador / Navegador"]
    Ops["Operador / Analista SOC"]
  end

  subgraph OOS["out_of_scope_net (Out-of-Scope PCI)"]
    WAF["waf\nModSecurity CRS :8445"]
    MUI["merchant-ui\nCheckout & Portal :3000"]
    MAPP["merchant-app\nAPI Comercios :8000"]
    OPS["ops-dashboard\nMFA TOTP :8090"]
  end

  subgraph SIEM["Observabilidad (siem_ingest_net)"]
    SHIP["waf-shipper\naudit.log tailer"]
    SIEMSVC["mini-siem\nReglas + Correlación :8004"]
  end

  subgraph CDE["cde_net (internal, 172.28.0.0/24)"]
    ORCH["iso-orchestrator\nISO 20022 XSD + 8583 :8002"]
    VAULT["token-vault-hsm\nPúblico :8443 / mTLS :8444"]
    ISS["issuer-simulator\nTCP/TLS :8583"]
    DB[("issuer-db\nPostgreSQL 16 ACID")]
  end

  Buyer -- "HTTPS" --> WAF
  WAF --> MUI
  WAF --> MAPP
  Buyer -- "iframe aislado HTTPS\nCSP + SRI" --> VAULT
  Ops -- "HTTPS + TOTP MFA" --> OPS

  MAPP -- "HTTPS + Idempotency-Key" --> ORCH
  ORCH -- "mTLS :8444\n172.28.0.10" --> VAULT
  ORCH -- "ISO 8583 binario\nTCP/TLS :8583" --> ISS
  ISS --> DB
  ISS -- "mTLS :8444" --> VAULT

  WAF -. "audit.log" .-> SHIP
  SHIP --> SIEMSVC
  OPS --> SIEMSVC
  ORCH -.-> SIEMSVC
  VAULT -.-> SIEMSVC
  ISS -.-> SIEMSVC
  MAPP -.-> SIEMSVC
```

---

## Flujos Reales Implementados

### 1. Tokenización `single_use` y `multi_use` (Card on File)
- El pagador ingresa la tarjeta dentro de un **`iframe` aislado** servido por `token-vault-hsm` (`https://localhost:8443/embed/card-form`) con detección de franquicia por BIN, validación Luhn en vivo y hashes **SRI `sha384`**.
- **Sin persistencia de CVV (PCI Req. 3.3.1.2):** el CVV/CVC nunca se almacena ni se tokeniza; solo transita en memoria volátil durante la autorización en curso.
- **Tokens `multi_use`:** asociados a `customer_id` en `vault.db`. En `merchant-app` solo se guardan metadatos no sensibles (`token_id`, `brand`, `last4`, `exp_month`, `exp_year`).
- **Control anti-fraude de propiedad:** intentar pagar con el `token_id` de otro `customer_id` devuelve `403` y emite alerta `CRITICAL token_ownership_violation` en `mini-siem`.
- **Revocación segura desde `out_of_scope_net`:** al eliminar una tarjeta guardada (`DELETE /customers/{customer_id}/payment-methods/{token_id}`), `merchant-app` invoca `POST https://iso-orchestrator:8002/tokens/revoke`, el orquestador revoca el token por mTLS `:8444` en la bóveda (`revoked_at`) y cualquier destokenización posterior es rechazada (`403`).

### 2. ISO 20022 con 7 esquemas XSD (CBPR+)
Validados en el borde por `iso-orchestrator` usando los XSD almacenados en `.agents/skills/iso20022-xsd-validator/resources/`:
- `head.001.001.04.xsd` (Business Application Header)
- `pain.001.001.12.xsd` (Iniciación de pago)
- `pacs.008.001.13.xsd` (Transferencia interbancaria — exige `<UETR>` y dirección estructurada `<Ctry>` / `<TwnNm>`)
- `pacs.002.001.15.xsd` (Reporte de estado de pago)
- `pacs.004.001.14.xsd` (Devolución / reembolso — integrado al botón **Reembolsar** en `merchant-portal`)
- `camt.053.001.13.xsd` (Cartola / conciliación)
- `camt.054.001.13.xsd` (Notificación de débito/crédito)

### 3. ISO 8583 binario sobre TCP/TLS + PostgreSQL ACID
- Comunicación `iso-orchestrator` ↔ `issuer-simulator` sobre sockets TCP binarios con TLS mutuo (`:8583`), framing de longitud, MTI de 4 dígitos, bitmap binario de 64/128 bits, campos `LLVAR`/`LLLVAR` y cálculo/verificación de **MAC (`DE 64`)**.
- **Mensajes soportados:** `0800`/`0810` (keepalive/echo), `0200`/`0210` (autorización financiera con asiento ACID en PostgreSQL) y `0420`/`0430` (reverso automático por timeout de socket preservando `STAN`/`DE 11`, `RRN`/`DE 37` y `UETR`).
- **Idempotencia:** `Idempotency-Key` en `POST /checkout` (`merchant-app`) y `POST /iso20022/pacs008` (`iso-orchestrator`), con persistencia en `/data/orchestrator.db` (incluyendo contador `STAN` y caché de respuestas).

### 4. Controles PCI DSS v4.0.1 y Ley 21.663 / ANCI
- **WAF (Req. 6.4.2):** ModSecurity OWASP CRS v4 delante de `merchant-ui` y `merchant-app` (`ALLOWED_METHODS: "GET HEAD POST OPTIONS DELETE"` para permitir eliminar tarjetas guardadas sin relajar reglas SQLi/XSS). Logs enviados automáticamente por `waf-shipper` hacia `mini-siem`.
- **CSP + SRI (Req. 6.4.3 / 11.6.1):** sin `'unsafe-inline'` en scripts, cabecera `report-to csp` hacia `mini-siem` y hashes `integrity="sha384-..."` en recursos locales.
- **MFA y CSRF en `ops-dashboard` (Req. 8.3.6 / 8.4.2):** contraseña de 12+ caracteres + TOTP MFA, *lockout* tras 5 intentos fallidos en 60 s (`429` + alerta `CRITICAL login_lockout`) y token CSRF en `/api/lab/*` y `/logout`.
- **Rate limiting en bóveda:** ventana deslizante en `/tokenize` y `/detokenize`.
- **Correlación temporal en `mini-siem`:** `PCI-DSS-10.4.1.1-CARD-TESTING` (`>10` rechazos `DE 39` `51`/`96` en 60 s) y `PCI-DSS-8.3.4-MFA-BRUTE-FORCE` (`>=5` fallos de autenticación/MFA en 60 s).
- **Alertas tempranas:** reporte de 3h listo para previsualización/descarga en la pestaña **SOC & Cumplimiento** de `ops-dashboard`.

---

## Inicio Rápido desde Cero

### 1. Clonar y configurar variables de entorno
```bash
cp .env.example .env
```
Edita `.env` y reemplaza las semillas/contraseñas por valores fuertes generados localmente (`HSM_KEK_HEX` debe tener exactamente 64 caracteres hexadecimales).

### 2. Generar la PKI / certificados mTLS locales
Requiere `openssl` (en Windows puedes usar Git Bash o WSL):
```bash
sh scripts/generate_pki.sh ./certs
```
Esto crea la CA interna (`ca.crt`, `ca.key`) y certificados firmados para `waf`, `ops-dashboard`, `token-vault-hsm`, `iso-orchestrator`, `issuer-simulator`, `issuer-db`, `e2e-client` y `merchant-app`. La carpeta `certs/` está ignorada en `.gitignore`.

### 3. Construir y levantar el ecosistema
```bash
docker compose config -q
docker compose up -d --build
```
Verifica que los 9 servicios base queden `(healthy)` y `waf-shipper` en estado `Up`:
```bash
docker compose ps
```

### 4. URLs principales

| Actor / Servicio | URL | Notas |
| --- | --- | --- |
| Checkout Pagador (`merchant-ui` vía WAF) | `https://localhost:8445/` | Protegido por ModSecurity CRS |
| Portal Comercio (`merchant-portal`) | `https://localhost:8445/merchant-portal` | Historial real en SQLite + reembolso `pacs.004` |
| Iframe aislado de tarjeta (`token-vault-hsm`) | `https://localhost:8443/embed/card-form` | Origen aislado para captura de PAN/CVV |
| Consola Operación & SOC (`ops-dashboard`) | `https://localhost:8090/` | Login usuario + contraseña 12+ chars + TOTP MFA |
| Ingesta y consulta `mini-siem` | `http://localhost:8004/events` | Eventos, alertas y reportes CSP/WAF |

> **Nota sobre TOTP en `ops-dashboard`:** el código MFA se calcula con el reloj UTC del contenedor. Si tu app autenticadora difiere en reloj, puedes generar el código vigente con:
> ```bash
> docker exec ops-dashboard python -c "import time; from app.main import generate_totp, CONFIG; print(generate_totp(CONFIG['totp_secret'], int(time.time())))"
> ```

---

## Pruebas y Auditoría PCI

### Suite E2E + Concurrencia
Si tienes Python/pytest en el host:
```bash
pytest -v
```
O ejecutándolas dentro del contenedor de `iso-orchestrator` (sin instalar dependencias en el host):
```bash
docker exec payment-sandbox-iso-orchestrator pytest -v tests/test_e2e_fire_tests.py tests/test_load_concurrency.py
```

### Escáner de aislamiento PCI y detección Luhn (*shadow data*)
```bash
python .agents/skills/pci-scope-audit/scripts/audit_pci.py --root .
```
Usa `--include-tests` si deseas listar los PANs sintéticos declarados dentro de archivos de pruebas unitarias/E2E.

---

## CI/CD
El flujo [`.github/workflows/ci.yml`](.github/workflows/ci.yml) ejecuta en cada push/PR:
- Compilación sintáctica (`python -m compileall`)
- Auditoría PCI (`audit_pci.py --root .`)
- Validación de `docker compose config -q`
- Pruebas unitarias por servicio
