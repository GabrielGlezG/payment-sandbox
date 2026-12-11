# AGENTS.md

Reglas globales siempre activas e invariantes obligatorios para este repositorio (`payment-sandbox`).

## Comandos oficiales

- Levantar y construir el entorno completo:
  ```bash
  docker compose up -d --build
  ```
- Ejecutar la suite de pruebas:
  ```bash
  pytest -v
  ```

## Frontera PCI DSS (Invariantes de aislamiento)

- `services/merchant-app` pertenece estrictamente a la zona **Out-of-Scope** de PCI DSS.
- **Red:** `services/merchant-app` **no puede** conectarse a la red `cde_net`.
- **Criptografía y tokenización:** `services/merchant-app` **no puede** importar librerías de descifrado ni invocar endpoints o funciones de destokenización de `token-vault-hsm`.
- **Datos sensibles de tarjeta (CHD/SAD):** `services/merchant-app` **jamás debe** guardar (en disco, memoria persistente o bases de datos) ni registrar (logs, trazas o métricas) **PAN**, **CVV** o **PIN**.

## Regla de monitoreo y seguridad

- Toda alerta o detección de fuga de **PAN** fuera de `token-vault-hsm` **debe** disparar un incidente en `mini-siem`.
