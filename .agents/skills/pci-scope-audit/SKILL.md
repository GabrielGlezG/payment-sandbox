---
name: pci-scope-audit
description: "Audita el aislamiento de red PCI DSS (Out-of-Scope vs cde_net), verifica ausencia de librerías de descifrado en merchant-app y escanea logs/BD con detector Luhn para encontrar shadow data (PAN/CVV/PIN). NO usar para construir tramas ISO 8583, validar XML ISO 20022 ni implementar lógica de negocio."
---

# PCI Scope Audit

Guía para verificar cumplimiento de la frontera PCI DSS sin modificar código productivo.

## Ejecución del script de auditoría

```bash
python .agents/skills/pci-scope-audit/scripts/audit_pci.py --root .
```

El script realiza dos verificaciones automáticas:
1. **Detección de *shadow data* (Luhn):** escanea archivos de texto, logs y bases de datos SQLite fuera de `services/token-vault-hsm` buscando secuencias numéricas de 13–19 dígitos que pasen el algoritmo de Luhn (posibles PANs filtrados) o etiquetas de CVV/PIN en claro.
2. **Aislamiento de red (`docker-compose.yml`):** verifica que `merchant-app` no esté conectado a `cde_net` y que no importe módulos de descifrado ni llame a endpoints de destokenización.

## Criterios de auditoría

- **0 hallazgos Luhn** en `services/merchant-app`, logs de aplicación y bases de datos comerciales.
- **`merchant-app` y `merchant-ui` aislados** exclusivamente en la red `out_of_scope_net` (sin acceso a `cde_net` ni a `:8444` de la bóveda).
- **WAF (`owasp/modsecurity-crs:nginx`):** mantener `ALLOWED_METHODS: "GET HEAD POST OPTIONS DELETE"` para permitir la eliminación de tarjetas guardadas (Card on File) sin relajar las reglas OWASP CRS contra SQLi/XSS ni el envío de logs vía `waf-shipper` hacia `mini-siem`.
- Toda fuga detectada debe reportarse como incidente en `mini-siem`.
