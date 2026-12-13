# PLAN_REAL.md — Plan Técnico de Migración a Ecosistema Real

> **Estado:** Borrador para aprobación (no se ha modificado ningún archivo del repositorio todavía).  
> **Base actual:** Commit `62eb376` en `master` (5 servicios base operativos con 5/5 pruebas E2E aprobadas).

---

## 1. Goal Description

Eliminar las simulaciones restantes del sandbox y añadir la capa web real manteniendo de forma estricta la frontera PCI DSS definida en [AGENTS.md](file:///C:/Users/Gabriel%20Gonzalez/Desktop/payment-sandbox/AGENTS.md):

1. **Capa Web Real (`waf` + `merchant-ui` + `iframe` en `token-vault-hsm` + `ops-dashboard`):**
   - **WAF (PCI Req. 6.4.2):** `owasp/modsecurity-crs:nginx` delante de `merchant-ui`, con reglas OWASP CRS activas (`SecRuleEngine On`) y logs JSON enviados a `mini-siem`.
   - **Captura aislada (PCI Req. 6.4.3 y 11.6.1):** `iframe` servido directamente desde `token-vault-hsm` (`/embed/card-form`), scripts con hashes **SRI (`sha384-...`)** y cabecera **CSP + `Reporting-Endpoints` / `report-to`** reportando violaciones a `mini-siem`. `merchant-ui` y `merchant-app` **jamás** tocan PAN, CVV ni PIN.
   - **Panel operativo (PCI Req. 8.3.6 y 8.4.2):** `ops-dashboard` protegido por usuario/contraseña ≥12 caracteres + MFA **TOTP** real (RFC 6238), sesiones firmadas `HttpOnly`/`Secure`/`SameSite=Strict`.
2. **Transporte y Criptografía Real (PCI Req. 4.2.1):**
   - **CA interna** (`ca-init` / script reproducible) que emite certificados X.509 v3 con SANs y **mTLS estricto (`CERT_REQUIRED`)** entre servicios del CDE, eliminando todo `verify=False` y todo fallback inseguro.
   - **Persistencia en `token-vault-hsm`:** mantener el cifrado por campo AES-GCM, separación KEK/DEK y bloques **TR-31** (`K0`/`D0`/`M3`/`P0`), migrando el almacenamiento volátil `:memory:` a volumen persistente (`/data/vault.db`) con tabla de bloques de llaves TR-31 cifrados para sobrevivir reinicios.
3. **Protocolos y Core Real:**
   - **TCP/IP binario sobre TLS (`iso-orchestrator` ↔ `issuer-simulator:8583`):** framing `!H` (2 bytes big-endian), MTI, bitmap binario 64/128 bits, `LLVAR`/`LLLVAR`, loop keepalive `0800`/`0810`, `0200`/`0210` con MAC `DE 64` real y `0420`/`0430` ante timeout de socket — **eliminando el modo raw sin framing** y envolviendo el socket con `ssl.SSLContext` mTLS.
   - **Core PostgreSQL ACID:** reemplazar `SimulatorState` en memoria (`dict`/`set`) en `issuer-simulator` por **PostgreSQL 16** con transacciones ACID (`SELECT ... FOR UPDATE`), ledger de doble partida, saldos y reversiones idempotentes.
   - **XSD reales ISO 20022:** colocar los esquemas oficiales de `iso20022.org` (`head.001`, `pain.001`, `pacs.008`, `pacs.002`, `pacs.004`, `camt.053`, `camt.054`) en `.agents/skills/iso20022-xsd-validator/resources/` y activar validación **fail-closed** (`REQUIRE_XSD=true`) en `iso-orchestrator`.

---

## 2. User Review Required

> [!IMPORTANT]
> **Descarga manual de XSD oficiales:** En la sesión anterior confirmamos que `iso20022.org` responde `HTTP 403` a descargas automatizadas. Para cumplir con validación XSD real contra esquemas oficiales, deberás descargar los 7 `.xsd` desde un navegador y colocarlos en `.agents/skills/iso20022-xsd-validator/resources/`. El plan incluye el listado exacto de archivos y el modo *fail-closed* al arrancar `iso-orchestrator`.

> [!WARNING]
> **Breaking change — Eliminación de `verify=False` y modo TCP raw:** Una vez activada la CA interna + mTLS, cualquier cliente HTTP/TCP sin certificado firmado por la CA interna será rechazado durante el handshake TLS. Los tests E2E deberán montar el certificado cliente de pruebas y `ca.crt`.

> [!CAUTION]
> **Aislamiento de red de `merchant-ui` y `waf`:** Tanto `waf` como `merchant-ui` pertenecen estrictamente a la zona **Out-of-Scope** (`out_of_scope_net`). Ninguno tendrá conectividad a `cde_net` ni a PostgreSQL. El `iframe` de `token-vault-hsm` se comunica directamente desde el navegador del usuario hacia el puerto TLS expuesto de `token-vault-hsm` (`:8443`), devolviendo al `merchant-ui` únicamente `{ token, last4, exp_month, exp_year }` vía `postMessage` con `origin` estricto.

---

## 3. Open Questions

> [!NOTE]
> Confirma tus preferencias en estos 3 puntos antes de iniciar la implementación:
> 1. **Base de datos de `token-vault-hsm`:** ¿Mantenemos SQLite persistente (`/data/vault.db`) con cifrado AES-GCM por campo y tabla `tr31_key_blocks`, o prefieres también una instancia PostgreSQL separada dentro de `cde_net` (`vault-db`)? *(Recomendado: PostgreSQL para `issuer-simulator` + SQLite cifrado persistente en `token-vault-hsm` para no duplicar servidores de BD salvo que lo requieras).*
> 2. **WAF:** ¿Usamos la imagen oficial `owasp/modsecurity-crs:nginx` (recomendada, reglas CRS reales listas) o Coraza WAF?
> 3. **Modo *fail-closed* XSD:** Mientras descargas los `.xsd` de `iso20022.org`, ¿dejamos `REQUIRE_XSD=true` como valor por defecto en `docker-compose.yml` (fallará el arranque hasta que estén los `.xsd`), o un flag en `.env` para validar durante el build?

---

## 4. Arquitectura Objetivo y Topología de Red

```mermaid
flowchart LR
    Browser["Navegador Usuario / Operador"]
    subgraph OOS["out_of_scope_net (Out-of-Scope PCI)"]
        WAF["waf (ModSecurity CRS :443 / :8080)"]
        MUI["merchant-ui (:3000)"]
        MAPP["merchant-app (:8000)"]
        OPS["ops-dashboard (:8090, Auth+TOTP)"]
    end
    subgraph SIEM["siem_ingest_net (internal: true)"]
        MS["mini-siem (:8004 + /csp-reports + /waf-logs)"]
    end
    subgraph CDE["cde_net (internal: true, mTLS estricto)"]
        VAULT["token-vault-hsm (:8443, iframe + HSM + TR-31)"]
        ORCH["iso-orchestrator (:8002, XSD + Keepalive 0800)"]
        ISSUER["issuer-simulator (:8583 TLS TCP, :8003 mTLS)"]
        PG[("issuer-db PostgreSQL 16 (:5432)")]
    end

    Browser -->|"HTTPS"| WAF
    WAF --> MUI
    MUI --> MAPP
    Browser -.->|"iframe HTTPS + SRI + CSP"| VAULT
    Browser -->|"HTTPS + TOTP"| OPS
    OPS -->|"HTTPS"| MS
    OPS -->|"mTLS"| VAULT
    MAPP -->|"HTTPS (token-only)"| ORCH
    ORCH <-->|"mTLS"| VAULT
    ORCH <-->|"TCP binario + mTLS (:8583)"| ISSUER
    ISSUER <-->|"mTLS"| VAULT
    ISSUER <-->|"ACID"| PG
    WAF -->|"audit JSON"| MS
    MAPP --> MS
    VAULT --> MS
    ORCH --> MS
    ISSUER --> MS
    Browser -.->|"CSP report-to"| MS
```

### 4.1 Matriz de Puertos y Redes

| Servicio | Puerto Interno | Puerto Host | Protocolo | Redes Docker | Zona PCI |
|---|---:|---:|---|---|---|
| `waf` | `8443` (HTTPS) | `8443`→`443` *(o `8444`)* | HTTPS + ModSecurity CRS | `out_of_scope_net`, `siem_ingest_net` | Out-of-Scope |
| `merchant-ui` | `3000` | *(solo vía WAF)* | HTTP interno detrás de WAF | `out_of_scope_net` | Out-of-Scope |
| `merchant-app` | `8000` | `8000` *(o interno)* | HTTP (token-only) | `out_of_scope_net` | Out-of-Scope |
| `ops-dashboard` | `8090` | `8090` | HTTPS (Auth ≥12 + TOTP) | `out_of_scope_net`, `siem_ingest_net` | Admin/Ops |
| `mini-siem` | `8004` | `8004` | HTTP/HTTPS (`/events`, `/csp-reports`, `/waf-logs`) | `out_of_scope_net`, `siem_ingest_net` | Observabilidad |
| `token-vault-hsm` | `8443` | `8443` | HTTPS (público solo `/embed/*` y `/tokenize`; **mTLS** en `/detokenize` y `/hsm/*`) | `out_of_scope_net`, `cde_net`, `siem_ingest_net` | **CDE** |
| `iso-orchestrator` | `8002` | `8002` | HTTPS / mTLS | `out_of_scope_net`, `cde_net`, `siem_ingest_net` | **CDE** |
| `issuer-simulator` | `8583` / `8003` | *(solo interno)* | **TCP binario sobre mTLS** / HTTPS mTLS | `cde_net`, `siem_ingest_net` | **CDE** |
| `issuer-db` | `5432` | *(solo interno)* | PostgreSQL 16 (TCP/TLS) | `cde_net` | **CDE** |

> **Nota sobre puertos host:** Como `token-vault-hsm` ya usa `8443` en host, `waf` se publicará en **`443:8443`** (o **`8444:8443`** si el puerto 443 está ocupado en Windows) para evitar colisión.

---

## 5. Diseño PKI: CA Interna y Certificados mTLS (PCI Req. 4.2.1)

Script reproducible `scripts/generate_pki.sh` (ejecutado vía servicio init o antes de `docker compose up`, salida en `./certs/` ignorada por `.gitignore`):

### 5.1 Jerarquía de Certificados
- **Root CA (`ca.crt` / `ca.key`):** ECDSA P-256 (o RSA-4096), validez 3650 días, `basicConstraints=critical,CA:TRUE`, `keyUsage=critical,keyCertSign,cRLSign`. La llave `ca.key` **no** se monta en ningún servicio de runtime.

| Certificado | CN | SANs (DNS) | EKU | Uso |
|---|---|---|---|---|
| `waf.{crt,key}` | `waf` | `localhost`, `waf` | `serverAuth` | Terminación HTTPS del WAF |
| `ops-dashboard.{crt,key}` | `ops-dashboard` | `localhost`, `ops-dashboard` | `serverAuth`, `clientAuth` | HTTPS UI + cliente hacia SIEM/Vault admin |
| `token-vault-hsm.{crt,key}` | `token-vault-hsm` | `localhost`, `token-vault-hsm`, `vault.local` | `serverAuth`, `clientAuth` | HTTPS `/embed/*` + servidor mTLS CDE |
| `iso-orchestrator.{crt,key}` | `iso-orchestrator` | `localhost`, `iso-orchestrator` | `serverAuth`, `clientAuth` | Servidor TLS + cliente mTLS hacia Vault e Issuer |
| `issuer-simulator.{crt,key}` | `issuer-simulator` | `issuer-simulator` | `serverAuth`, `clientAuth` | Servidor TCP/TLS `:8583` + control `:8003` + cliente hacia Vault |
| `issuer-db.{crt,key}` | `issuer-db` | `issuer-db` | `serverAuth` | TLS de PostgreSQL 16 en `cde_net` |

### 5.2 Reglas de Enforcement mTLS (Sin fallback inseguro)
- En `token-vault-hsm` (`:8443`):
  - Rutas públicas de navegador (`GET /embed/card-form`, `GET /embed/card-form.js`, `POST /tokenize`): TLS servidor obligatorio; CORS/CSP `frame-ancestors` restringido al origen de `waf`/`merchant-ui`.
  - Rutas internas CDE (`POST /detokenize`, `POST /hsm/mac/*`, `POST /hsm/pinblock`): exigir **CN=`iso-orchestrator`** (para `/detokenize`) o CN en `{iso-orchestrator, issuer-simulator}` (para `/hsm/*`) extraído del certificado cliente mTLS (`ssl.CERT_OPTIONAL` en el listener público combinado, **o** mejor aún: **dos listeners separados** — `:8443` público HTTPS solo para `/embed/*` + `/tokenize`, y `:8444` **solo en `cde_net` con `ssl.CERT_REQUIRED`** para `/detokenize` y `/hsm/*`). **Recomendamos los dos listeners** para separación física a nivel de socket.
- En `iso-orchestrator` ↔ `issuer-simulator:8583`:
  - `ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)` / `PROTOCOL_TLS_SERVER` con `minimum_version = ssl.TLSVersion.TLSv1_3`, `verify_mode = ssl.CERT_REQUIRED`, `load_verify_locations(ca.crt)`.
  - Se elimina todo `verify=False` en `services/merchant-app/app/main.py`, `services/iso-orchestrator/app/clients.py`, `services/issuer-simulator/app/clients.py` y `tests/test_e2e_fire_tests.py`.

---

## 6. Esquema de Base de Datos PostgreSQL (`issuer-db`)

Reemplaza el estado en memoria de `services/issuer-simulator/app/state.py` con persistencia **ACID real** en PostgreSQL 16 (`migrations/001_init.sql`):

```sql
-- 1. Cuentas emisoras con saldo disponible y retenido
CREATE TABLE accounts (
    account_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    pan_token         TEXT NOT NULL UNIQUE,          -- tok_v1_<24_hex>, nunca PAN en claro
    last4             CHAR(4) NOT NULL,
    currency          CHAR(3) NOT NULL DEFAULT 'USD',
    balance_minor     BIGINT NOT NULL CHECK (balance_minor >= 0),
    held_minor        BIGINT NOT NULL DEFAULT 0 CHECK (held_minor >= 0),
    status            TEXT NOT NULL CHECK (status IN ('ACTIVE', 'FROZEN', 'CLOSED')),
    created_at_utc    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Transacciones ISO 8583 (clave de idempotencia STAN + RRN + MTI)
CREATE TABLE transactions (
    tx_id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    stan              CHAR(6) NOT NULL,
    rrn               CHAR(12) NOT NULL,
    mti               CHAR(4) NOT NULL CHECK (mti IN ('0200', '0420')),
    uetr              UUID,
    account_id        UUID REFERENCES accounts(account_id),
    amount_minor      BIGINT NOT NULL CHECK (amount_minor > 0),
    currency          CHAR(3) NOT NULL,
    auth_code         CHAR(6),
    response_code     CHAR(2) NOT NULL,              -- DE 39
    status            TEXT NOT NULL CHECK (status IN ('AUTHORIZED', 'DECLINED', 'REVERSED', 'ERROR')),
    mac_verified      BOOLEAN NOT NULL DEFAULT FALSE,
    original_tx_id    UUID REFERENCES transactions(tx_id),
    created_at_utc    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (stan, rrn, mti)
);

-- 3. Ledger inmutable de doble partida (auditoría financiera ACID)
CREATE TABLE ledger_entries (
    entry_id          BIGSERIAL PRIMARY KEY,
    tx_id             UUID NOT NULL REFERENCES transactions(tx_id),
    account_id        UUID NOT NULL REFERENCES accounts(account_id),
    entry_type        TEXT NOT NULL CHECK (entry_type IN ('DEBIT_HOLD', 'CREDIT_REVERSAL', 'SETTLE_DEBIT')),
    amount_minor      BIGINT NOT NULL CHECK (amount_minor > 0),
    balance_after     BIGINT NOT NULL,
    created_at_utc    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Configuración persistente de control (delay / mac_verifier)
CREATE TABLE simulator_controls (
    id                INT PRIMARY KEY CHECK (id = 1),
    delay_ms          INT NOT NULL DEFAULT 0 CHECK (delay_ms >= 0),
    mac_verifier_on   BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at_utc    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO simulator_controls (id, delay_ms, mac_verifier_on) VALUES (1, 0, TRUE)
ON CONFLICT (id) DO NOTHING;

CREATE INDEX idx_tx_stan_rrn ON transactions (stan, rrn);
CREATE INDEX idx_ledger_tx ON ledger_entries (tx_id);
```

### Semántica ACID
- **`0200` (Autorización):** `BEGIN` → `SELECT balance_minor, held_minor FROM accounts WHERE pan_token = $1 FOR UPDATE` → si `balance_minor - held_minor < amount_minor`, registrar `DECLINED` (`DE 39 = '51'`); si alcanza, incrementar `held_minor`, insertar `transactions` (`AUTHORIZED`, `DE 39 = '00'`), insertar `ledger_entries` (`DEBIT_HOLD`) → `COMMIT`.
- **`0420` (Reverso idempotente):** `BEGIN` → buscar `0200` por `(stan, rrn)` `FOR UPDATE` → si ya existe reverso `0420`, responder `0430` `DE 39 = '00'` sin duplicar abono; si está `AUTHORIZED`, decrementar `held_minor`, actualizar a `REVERSED`, insertar `transactions` (`0420`) y `ledger_entries` (`CREDIT_REVERSAL`) → `COMMIT`.

### Persistencia adicional en `token-vault-hsm` (`/data/vault.db`)
Agregar tabla `tr31_key_blocks (key_id PRIMARY KEY, key_usage, algorithm, key_version, tr31_block, is_active, created_at_utc)` para que las rotaciones de DEK y los bloques TR-31 importados sobrevivan reinicios del contenedor.

---

## 7. Proposed Changes (por componente)

### Infraestructura PKI y Base de Datos
#### [NEW] `scripts/generate_pki.sh`
Genera Root CA y certificados X.509 v3 con SANs en `./certs/` (sin commitear `*.key`).
#### [NEW] `services/issuer-simulator/migrations/001_init.sql`
DDL PostgreSQL 16 (sección 6) + datos seed opcionales para pruebas (`accounts` con saldo inicial).
#### [MODIFY] `.gitignore`, `.env.example`, `docker-compose.yml`
Ignorar `certs/*.key`, `certs/*.crt`; añadir servicios `waf`, `merchant-ui`, `ops-dashboard`, `issuer-db` y volúmenes `vault_data`, `issuer_pg_data`, `waf_logs`.

---

### Capa Web Real (`waf`, `merchant-ui`, `ops-dashboard`)
#### [NEW] `services/waf/` (`Dockerfile`, `default.conf.template`, `modsecurity-rules.conf`)
Imagen basada en `owasp/modsecurity-crs:nginx` con `SecRuleEngine On`, reverse proxy TLS hacia `merchant-ui:3000` y reenvío de logs JSON de bloqueos/anomalías a `mini-siem` (`POST /waf-logs`).
#### [NEW] `services/merchant-ui/` (`Dockerfile`, `requirements.txt`, `app/main.py`, `static/checkout.html`, `static/checkout.js`)
Frontend ligero en zona Out-of-Scope que:
- Embebe `<iframe src="https://localhost:8443/embed/card-form" sandbox="allow-scripts allow-same-origin allow-forms">`.
- Incluye atributos `integrity="sha384-..."` (`crossorigin="anonymous"`) en todos sus `<script>` y calcula/verifica los hashes en build.
- Emite cabeceras `Reporting-Endpoints: csp="http://localhost:8004/csp-reports"` y `Content-Security-Policy: default-src 'self'; frame-src https://localhost:8443 https://vault.local:8443; script-src 'self'; report-to csp; report-uri http://localhost:8004/csp-reports`.
- Recibe únicamente `{ token, last4, exp_month, exp_year }` vía `postMessage` y reenvía a `merchant-app /checkout`.
#### [NEW] `services/ops-dashboard/` (`Dockerfile`, `requirements.txt`, `app/main.py`, `static/`)
Dashboard operativo protegido con login real: usuario + contraseña ≥12 caracteres (PBKDF2-SHA256) + código **TOTP MFA** (RFC 6238), cookies de sesión `HttpOnly; Secure; SameSite=Strict`, y vistas para alertas de `mini-siem`, reporte ANCI 3h, estado de llaves TR-31 en `token-vault-hsm` y métricas del ledger PostgreSQL.

---

### Servicios CDE y Observabilidad Existentes
#### [MODIFY] `services/token-vault-hsm/app/{main.py,config.py,hsm.py,vault.py}`
- Persistir `vault.db` en `/data/vault.db` y tabla `tr31_key_blocks` (sin `:memory:` en runtime).
- Agregar `GET /embed/card-form` + `GET /embed/card-form.js` con SRI (`sha384-...`) y CSP estricta (`frame-ancestors`, `report-to`).
- Separar listener público HTTPS (`:8443`) y listener CDE mTLS (`:8444`, `CERT_REQUIRED`).
#### [MODIFY] `services/issuer-simulator/app/{tcp_server.py,processor.py,state.py,api.py,clients.py}`
- Envolver `asyncio.start_server` en `ssl.SSLContext` mTLS (`TLSv1.3`, `CERT_REQUIRED`), eliminar modo TCP sin framing `!H`.
- Reemplazar `SimulatorState` en memoria por repositorio `asyncpg` contra `issuer-db` (PostgreSQL ACID).
- Eliminar `verify=False` en `HsmHttpMacClient`.
#### [MODIFY] `services/iso-orchestrator/app/{clients.py,iso20022.py,config.py,main.py}`
- Conectar a `issuer-simulator:8583` usando `asyncio.open_connection(..., ssl=mtls_ctx)` con framing `!H` y tarea en segundo plano de keepalive `0800`/`0810` (DE 70=`301`).
- Activar `REQUIRE_XSD=true` para cargar y validar obligatoriamente los 7 XSD oficiales en `resources/` (`head.001`, `pain.001`, `pacs.008`, `pacs.002`, `pacs.004`, `camt.053`, `camt.054`).
- Eliminar `verify=False` en `TokenVaultClient`.
#### [MODIFY] `services/merchant-app/app/main.py`
- Eliminar `verify=False` y usar `ca.crt` para hablar con `iso-orchestrator`.
#### [MODIFY] `services/mini-siem/app/{main.py,rules.py,models.py}`
- Añadir `POST /csp-reports` (PCI Req. 6.4.3 / 11.6.1 → alerta `PCI-DSS-11.6.1` si detecta script/origen no autorizado).
- Añadir `POST /waf-logs` (PCI Req. 6.4.2 → alerta ante bloqueos ModSecurity CRS).

---

## 8. Verification Plan

### Automated Tests
1. **Unitarios por servicio** (`pytest -v`):
   - `services/token-vault-hsm/tests/`: persistencia TR-31 tras reinicio, rechazo sin cert mTLS en `:8444`, headers CSP/SRI en `/embed/card-form`.
   - `services/issuer-simulator/tests/`: transacciones ACID (saldo insuficiente `DE 39=51`, hold `0200`, reverso idempotente `0420`), rechazo sin cert cliente TLS.
   - `services/iso-orchestrator/tests/`: validación XSD real contra los 7 `.xsd` en `resources/`, keepalive `0800`/`0810` sobre TLS.
   - `services/ops-dashboard/tests/`: rechazo contraseña `<12` chars, rechazo TOTP inválido, acceso autorizado con MFA válido.
   - `services/mini-siem/tests/`: ingesta de `POST /csp-reports` y `POST /waf-logs` disparando alertas correspondientes.
2. **Pruebas de fuego E2E (`tests/test_e2e_fire_tests.py`):**
   - Mantener 5/5 pruebas actuales **sobre mTLS real** (sin `verify=False`) + añadir:
     - **Prueba 6 (WAF CRS):** enviar payload SQLi/XSS hacia `waf` → bloqueo `403` + alerta en `mini-siem`.
     - **Prueba 7 (CSP/SRI):** enviar violación `report-to` a `mini-siem /csp-reports` → alerta `PCI-DSS-11.6.1`.
     - **Prueba 8 (PostgreSQL ACID):** autorizar `0200` → verificar `held_minor` en BD → timeout `0420` → verificar `held_minor == 0` y entrada `CREDIT_REVERSAL`.
     - **Prueba 9 (mTLS negativo):** intentar conexión a `issuer-simulator:8583` o `token-vault-hsm:8444` sin certificado cliente → rechazo en handshake TLS.
3. **Auditoría PCI (`audit_pci.py --root .`):** confirmar `merchant-ui`, `waf` y `merchant-app` aislados en `out_of_scope_net` y 0 fugas Luhn.

### Manual Verification
1. Abrir `https://localhost:8444` (WAF → `merchant-ui`), verificar en DevTools que el formulario de tarjeta carga dentro del `<iframe>` de `token-vault-hsm`, los scripts tienen `integrity="sha384-..."` y `merchant-ui` nunca recibe el PAN en red.
2. Completar un pago con tarjeta sintética Luhn y confirmar que aparece el saldo retenido en PostgreSQL y la trazabilidad `UETR` en `ops-dashboard`.
3. Abrir `https://localhost:8090` (`ops-dashboard`), iniciar sesión con usuario/contraseña ≥12 caracteres + TOTP y revisar alertas de `mini-siem`, reporte ANCI 3h y estado de llaves TR-31.
