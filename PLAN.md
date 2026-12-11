# PLAN.md — Arquitectura e Implementación de `payment-sandbox`

Plan aprobado para implementar los 5 microservicios en Python (FastAPI + Docker Compose), cumpliendo `AGENTS.md` y `.agents/rules/`.

---

## 1. Topología de Red y Puertos (`docker-compose.yml`)

### Redes Docker aisladas
1. **`out_of_scope_net`** (bridge): zona *Out-of-Scope* PCI DSS. Conecta `merchant-app`, `iso-orchestrator` (interfaz de entrada comercial), `token-vault-hsm` (solo interfaz de tokenización abierta) y `mini-siem`.
2. **`cde_net`** (bridge, `internal: true`): zona **CDE** estrictamente aislada. Conecta exclusivamente `token-vault-hsm`, `iso-orchestrator` e `issuer-simulator`. `merchant-app` **jamás** se conecta a esta red.
3. **`siem_ingest_net`** (bridge, `internal: true`): canal de observabilidad transversal para envío de logs inmutables UTC desde los servicios CDE hacia `mini-siem`.

### Puertos y protocolos
| Servicio | Puerto(s) | Protocolo | Redes | Rol |
|---|---:|---|---|---|
| `merchant-app` | `8000` | HTTP | `out_of_scope_net` | Comercio Out-of-Scope (solo tokens) |
| `token-vault-hsm` | `8443` | HTTPS (TLS) | `out_of_scope_net`, `cde_net`, `siem_ingest_net` | Bóveda PCI + HSM simulado (TR-31/KEK/DEK) |
| `iso-orchestrator` | `8002` | HTTPS (TLS) | `out_of_scope_net`, `cde_net`, `siem_ingest_net` | Validación ISO 20022 XSD y traducción a ISO 8583 |
| `issuer-simulator` | `8583` / `8003` | TCP binario / HTTP | `cde_net`, `siem_ingest_net` | Switch/emisor ISO 8583 + control de retardo |
| `mini-siem` | `8004` | HTTP | `out_of_scope_net`, `siem_ingest_net` | Ingesta UTC, reglas PCI 10.4.1.1/10.7.2/12.10.7 y alerta ANCI 3h |

### TLS y Secretos
- Certificados TLS autofirmados generados en build/entrypoint para `token-vault-hsm` (`8443`) e `iso-orchestrator` (`8002`).
- Secretos (KEK inicial, semilla HMAC, secreto TOTP admin, credenciales de servicio entre `iso-orchestrator` y `token-vault-hsm`) inyectados mediante variables de entorno (`.env`, con `.env.example` documentado sin secretos reales). Prohibido *hardcodear* llaves o contraseñas.

---

## 2. Formato Exacto de Tokens

- **Formato:** `tok_v1_<24_hex>` (ejemplo: `tok_v1_9f8a7b6c5d4e3f2a1b0c9d8e`), generado mediante HMAC-SHA256 / UUID no reversible sobre el PAN dentro de `token-vault-hsm`.
- **Metadata permitida fuera de CDE:** `token`, `last4` (últimos 4 dígitos), `exp_month`, `exp_year`.
- **Prohibición absoluta:** `merchant-app` jamás recibe, almacena ni loguea `PAN`, `CVV` ni `PIN`.

---

## 3. Contratos por Servicio

### 3.1 `services/token-vault-hsm`
- **Criptografía y llaves:**
  - Separación estricta **KEK** (Key Encryption Key) y **DEK** (Data Encryption Key).
  - Bloques de llaves simulados estilo **TR-31 / AKB** (encabezado de versión, uso permitido, algoritmo y payload cifrado/envuelto por KEK).
  - Cifrado a nivel de campo (AES-GCM / Fernet derivado de DEK) para PAN en reposo dentro de la bóveda.
- **Endpoints TLS (`:8443`):**
  - `POST /tokenize`: acceso abierto (para captura/tokenización inicial); recibe PAN + expiración, valida Luhn, cifra en bóveda y retorna `{ "token": "tok_v1_...", "last4": "1234" }`. Nunca loguea PAN.
  - `POST /detokenize`: **restringido exclusivamente a `iso-orchestrator`** (requiere header/token de servicio válido + verificación de origen). Retorna PAN para armar `DE 2` dentro del CDE.
  - `POST /hsm/mac/sign` y `POST /hsm/mac/verify`: cálculo y verificación de MAC (`DE 64` / `DE 128`) sobre trama/campos ISO 8583.
  - `POST /hsm/pinblock`: generación/verificación simulada de PIN Block / PVV.
  - `POST /admin/*`: endpoints administrativos protegidos con **contraseña ≥ 12 caracteres + MFA (TOTP)**.

### 3.2 `services/issuer-simulator`
- **Socket TCP binario (`:8583`):**
  - Parser y serializador binario ISO 8583 con MTI (4 dígitos), Bitmap primario (64 bits) y secundario (128 bits), campos fijos, `LLVAR` (2 dígitos) y `LLLVAR` (3 dígitos).
  - Flujos soportados:
    - `0800` → `0810` (Network Management: sign-on `001` / echo `301`).
    - `0200` → `0210` (Autorización financiera).
    - `0420` → `0430` (Reverso por timeout/fallo, preservando `DE 11` STAN y `DE 37` RRN).
  - Verificación obligatoria de MAC (`DE 64` / `DE 128`) contra `token-vault-hsm` antes de aprobar; si el MAC falla o está alterado, responder con `DE 39 = "96"` (o código de error de seguridad) y emitir evento crítico a `mini-siem`.
- **API de control (`:8003`):**
  - `POST /control/delay`: configura retardo artificial en milisegundos para forzar timeouts en `0200`.
  - `POST /control/mac-verifier`: permite simular caída del verificador de MAC (prueba de fuego 5 → dispara alerta Req. 10.7.2 en `mini-siem`).

### 3.3 `services/iso-orchestrator`
- **Endpoints TLS (`:8002`):**
  - `POST /iso20022/pain001` y `POST /iso20022/pacs008`: reciben XML con envolvente `head.001` (`<AppHdr>`) + `<Document>`.
  - `POST /iso20022/pacs004`: devolución/return de pago.
  - `GET /iso20022/camt053`: conciliación / estado de cuenta periódico.
- **Validación y traducción:**
  - Validación XSD con `lxml` contra los esquemas de `.agents/skills/iso20022-xsd-validator/resources/` (y validación estructural estricta si algún XSD externo no está presente, manteniendo compatibilidad XSD).
  - Validación obligatoria de `<UETR>` (UUID v4) y dirección postal estructurada (`<PstlAdr>` con `<TwnNm>` y `<Ctry>`): rechazo inmediato HTTP 422 antes de contactar `issuer-simulator`.
  - Destokenización en `token-vault-hsm` dentro del CDE, registro explícito de truncamiento **`TRNR`/`TRFR`** al mapear campos largos ISO 20022 hacia ISO 8583 `0200`.
  - Envío TCP binario `0200` a `issuer-simulator:8583` con MAC `DE 64`. Ante timeout, disparo automático de reverso `0420` manteniendo exactamente `STAN` (`DE 11`) y `RRN` (`DE 37`).
  - Emisión de respuesta `pacs.002` y notificación `camt.054` conservando el `UETR` original inalterado.

### 3.4 `services/merchant-app`
- **API HTTP (`:8000`) en `out_of_scope_net`:**
  - `POST /checkout`: recibe `token` (`tok_v1_...`), monto, moneda y datos no sensibles del comercio; arma o invoca flujo hacia `iso-orchestrator` usando exclusivamente tokens.
  - `GET /orders/{id}`: consulta estado en BD comercial local (SQLite), almacenando únicamente `token` y `last4`.
  - **Restricciones absolutas:** sin librerías criptográficas de descifrado, sin acceso a `cde_net`, sin llamadas a `/detokenize`, sin almacenar ni loguear PAN/CVV/PIN.

### 3.5 `services/mini-siem`
- **API HTTP (`:8004`) en `out_of_scope_net` + `siem_ingest_net`:**
  - `POST /events`: ingesta de eventos inmutables con timestamp **UTC** (`append-only` en almacenamiento local).
  - `GET /alerts`: lista alertas generadas por reglas automáticas:
    - **Req. 10.4.1.1:** revisión automática diaria/periódica de logs críticos y anomalías.
    - **Req. 10.7.2:** detección inmediata de fallo de controles de seguridad críticos (ej. caída del verificador de MAC o rechazo MAC inválido).
    - **Req. 12.10.7:** escaneo Luhn sobre payloads/logs ingresados fuera de `token-vault-hsm` para detectar fugas de PAN (*shadow data*).
  - `GET /reports/anci-early-warning`: generador de reporte de alerta temprana de **3 horas tipo ANCI** en JSON/Markdown ante incidentes críticos.

---

## 4. Data Elements ISO 8583 Definidos

| Mensaje | Bitmap | Data Elements obligatorios |
|---|---|---|
| `0800` / `0810` | 128 bits (bit 1 activo) | `DE 7`, `DE 11`, `DE 70` (`001`/`301`), `DE 39` (en `0810`), `DE 128` (MAC) |
| `0200` / `0210` | 64 bits | `DE 2` (PAN LLVAR), `DE 3`, `DE 4`, `DE 7`, `DE 11` (STAN), `DE 12`, `DE 13`, `DE 22`, `DE 25`, `DE 32`, `DE 37` (RRN), `DE 38` (en `0210`), `DE 39` (en `0210`), `DE 41`, `DE 42`, `DE 49`, `DE 52` (opcional), `DE 64` (MAC) |
| `0420` / `0430` | 128 bits (bit 1 activo) | Mismos campos base que `0200` preservando `DE 11` y `DE 37` exactos + `DE 90` (Original Data Elements), `DE 39` (en `0430`), `DE 128` (MAC) |

---

## 5. Estrategia de Pruebas (`pytest -v`)

- **Pruebas unitarias por servicio:** `services/<servicio>/tests/` para lógica aislada (TR-31/cifrado, parser binario 8583, XSD/UETR/truncamiento, Luhn/SIEM).
- **Pruebas de fuego E2E (`tests/test_e2e_fire_tests.py`):**
  1. Integridad MAC (`DE 64`): alteración de 1 dígito de `DE 4` → rechazo `DE 39` + alerta `mini-siem`.
  2. Reverso por timeout: retardo en `issuer-simulator` → disparo `0420`/`0430` con mismo `DE 11`, `DE 37` y `UETR` intacto en `pacs.002`.
  3. Validación XSD y CBPR+: rechazo previo de `pacs.008` sin `<UETR>` o sin `<Ctry>`/`<TwnNm>`.
  4. Segmentación CDE y Shadow Data: 50 transacciones, bloqueo de conexión desde `merchant-app` hacia `cde_net` y `/detokenize`, 0 fugas Luhn.
  5. Fallo de control y fuga simulada: caída de verificador MAC + PAN sintético en log fuera de CDE → alerta Req. 10.7.2 / 12.10.7 + plantilla ANCI 3h.
