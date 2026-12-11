---
name: payment-e2e-tests
description: "Guía para ejecutar con pytest las 5 pruebas de fuego E2E del ecosistema de pagos (MAC DE 64, reverso 0420/0430, validación XSD/CBPR+, segmentación CDE/Luhn y fallo de control/alerta ANCI). NO usar para desarrollo individual de servicios ni auditoría estática sin contenedores activos."
---

# Payment E2E Tests (5 Pruebas de Fuego)

Guía para ejecutar y verificar la suite end-to-end contra los 5 servicios levantados con `docker compose up -d --build`.

## Comando oficial

```bash
pytest -v
```

## Las 5 pruebas de fuego y criterios de aceptación

1. **Integridad MAC (`DE 64`):**
   - Alterar 1 dígito de `DE 4` en tránsito hacia `issuer-simulator`.
   - Esperado: rechazo inmediato con `DE 39` de error y registro de alerta en `mini-siem`.
2. **Reverso por timeout (`0420`/`0430`):**
   - Activar retardo configurable en `issuer-simulator` durante un `0200`.
   - Esperado: disparo automático de `0420` y recepción de `0430` preservando exactamente `STAN` (`DE 11`), `RRN` (`DE 37`) y `UETR` intacto en `pacs.002`.
3. **Validación XSD y CBPR+:**
   - Enviar un `pacs.008` sin `<UETR>` y otro con dirección postal sin `<Ctry>` o `<TwnNm>`.
   - Esperado: rechazo en `iso-orchestrator` antes de tocar `issuer-simulator`.
4. **Segmentación CDE y Shadow Data:**
   - Ejecutar 50 transacciones completas.
   - Intentar conexión desde `merchant-app` hacia `cde_net` y al endpoint de destokenización de `token-vault-hsm` (deben fallar/bloquearse).
   - Ejecutar escaneo Luhn sobre logs y BD comercial confirmando 0 fugas de PAN, CVV o PIN.
5. **Fallo de control y fuga simulada:**
   - Simular caída del verificador de MAC e inyectar un PAN Luhn sintético en un log fuera del CDE.
   - Esperado: alerta inmediata en `mini-siem` (Req. 10.7.2 y 12.10.7) y generación de plantilla de alerta temprana 3h ANCI.
