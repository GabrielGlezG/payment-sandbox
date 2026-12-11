---
name: iso20022-xsd-validator
description: "Valida mensajes XML ISO 20022 (pain.001, pacs.008, pacs.002, pacs.004, camt.053, camt.054) con envolvente head.001 contra esquemas XSD en resources/, verificando UETR y direcciones estructuradas. NO usar para tramas binarias ISO 8583, APIs JSON de merchant-app ni gestión de llaves HSM."
---

# ISO 20022 XSD Validator

Guía operativa para validar mensajes XML ISO 20022 / CBPR+ en `services/iso-orchestrator`.

## Esquemas en `resources/`

Coloca los XSD oficiales descargados desde `https://www.iso20022.org/iso20022-message-definitions` en `resources/`:
- `head.001.001.*.xsd` (Business Application Header)
- `pain.001.001.*.xsd` (Customer Credit Transfer Initiation)
- `pacs.008.001.*.xsd` (FI to FI Customer Credit Transfer)
- `pacs.002.001.*.xsd` (FI to FI Payment Status Report)
- `pacs.004.001.*.xsd` (Payment Return)
- `camt.053.001.*.xsd` (Bank to Customer Statement)
- `camt.054.001.*.xsd` (Bank to Customer Debit Credit Notification)

Ver [resources/README.md](resources/README.md) para detalles de descarga.

## Reglas de validación en `iso-orchestrator`

1. **Validación XSD previa (`lxml.etree.XMLSchema`):** validar tanto el bloque `<AppHdr>` (`head.001`) como `<Document>` antes de traducir a ISO 8583 o emitir respuestas.
2. **Trazabilidad `UETR`:** confirmar presencia de `<UETR>` válido (UUID v4) y propagarlo sin modificaciones a lo largo de `pain.001` → `pacs.008` → `pacs.002` / `pacs.004` / `camt.053` / `camt.054`.
3. **Direcciones estructuradas (`PstlAdr`):** rechazar en la entrada cualquier mensaje cuya dirección postal omita `<TwnNm>` o `<Ctry>`.
4. **Rechazo temprano:** todo XML inválido debe rechazarse antes de invocar a `issuer-simulator`.
