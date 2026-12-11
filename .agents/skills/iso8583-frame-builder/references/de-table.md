# Tabla de Data Elements ISO 8583

Referencia de Data Elements (DE) usados en `issuer-simulator` e `iso-orchestrator`.

| DE | Nombre | Formato | Longitud / Prefijo | Notas de uso |
|---:|---|---|---|---|
| 1 | Secondary Bitmap | `b` | Fija (8 bytes / 64 bits) | Presente si bit 1 del bitmap primario = `1` |
| 2 | Primary Account Number (PAN) | `n` | `LLVAR` (hasta 19) | Enmascarar o tokenizar fuera de CDE |
| 3 | Processing Code | `n` | Fija (6) | Ej. `000000` compra |
| 4 | Amount, Transaction | `n` | Fija (12) | En centavos con ceros a la izquierda |
| 7 | Transmission Date & Time | `n` | Fija (10) | `MMDDhhmmss` (UTC) |
| 11 | Systems Trace Audit Number (STAN) | `n` | Fija (6) | Preservar idéntico en `0420`/`0430` |
| 12 | Time, Local Transaction | `n` | Fija (6) | `hhmmss` |
| 13 | Date, Local Transaction | `n` | Fija (4) | `MMDD` |
| 14 | Date, Expiration | `n` | Fija (4) | `YYMM` |
| 18 | Merchant Type (MCC) | `n` | Fija (4) | Código categoría comercio |
| 22 | POS Entry Mode | `n` | Fija (3) | Ej. `051` chip, `012` e-commerce |
| 25 | POS Condition Code | `n` | Fija (2) | Ej. `00` normal, `59` e-commerce |
| 32 | Acquiring Institution ID | `n` | `LLVAR` (hasta 11) | Identificador adquirente |
| 35 | Track 2 Data | `z` | `LLVAR` (hasta 37) | Nunca persistir ni loguear |
| 37 | Retrieval Reference Number (RRN) | `an` | Fija (12) | Preservar idéntico en `0420`/`0430` |
| 38 | Authorization ID Response | `an` | Fija (6) | Código de aprobación en `0210` |
| 39 | Response Code | `an` | Fija (2) | Obligatorio en `0810`, `0210`, `0430` (`00` aprobado) |
| 41 | Card Acceptor Terminal ID | `ans` | Fija (8) | ID de terminal |
| 42 | Card Acceptor ID Code | `ans` | Fija (15) | ID de comercio |
| 43 | Card Acceptor Name/Location | `ans` | Fija (40) | Nombre y ubicación |
| 48 | Additional Data | `ans` | `LLLVAR` (hasta 999) | Datos adicionales / tokenización |
| 49 | Currency Code, Transaction | `n` | Fija (3) | ISO 4217 numérico (ej. `152` CLP, `840` USD) |
| 52 | PIN Data | `b` | Fija (8 bytes) | PIN Block cifrado; jamás loguear |
| 55 | ICC / EMV System Data | `b` | `LLLVAR` (hasta 999) | Tags TLV EMV |
| 64 | Message Authentication Code (MAC) | `b` | Fija (8 bytes) | Obligatorio si bitmap es de 64 bits |
| 70 | Network Management Info Code | `n` | Fija (3) | Usado en `0800`/`0810` (`001` sign-on, `301` echo) |
| 90 | Original Data Elements | `n` | Fija (42) | MTI + STAN + DateTime + Acq + Fwd en `0420` |
| 128 | Message Authentication Code (MAC) | `b` | Fija (8 bytes) | Obligatorio si bitmap es de 128 bits |
