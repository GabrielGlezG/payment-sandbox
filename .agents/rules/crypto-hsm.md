---
trigger: model_decision
description: "Reglas de criptografía, gestión de llaves HSM/TR-31, TLS entre servicios y autenticación administrativa en token-vault-hsm."
---

# Reglas de Criptografía y Seguridad HSM

Al diseñar o modificar componentes criptográficos, manejo de llaves, comunicaciones entre servicios o endpoints administrativos de `token-vault-hsm`:

- **Separación KEK/DEK:** mantener separación estricta entre **Key Encryption Keys (KEK)** y **Data Encryption Keys (DEK)**; nunca usar la misma llave para cifrar datos y envolver otras llaves.
- **Bloques de llaves:** representar e intercambiar llaves simétricas mediante bloques simulados estilo **TR-31 / AKB** con su encabezado de atributos y uso permitido.
- **Cero secretos hardcodeados:** prohibido incluir llaves criptográficas, tokens maestros, semillas TOTP o contraseñas *hardcodeadas* en código fuente o configuración versionada; inyectar mediante variables de entorno o secretos en tiempo de ejecución.
- **TLS entre servicios:** toda comunicación de red entre microservicios (especialmente hacia/desde `token-vault-hsm`) debe realizarse sobre **TLS**. En el puerto mTLS (`8444`), enlazar explícitamente a la IP de `cde_net` (`172.28.0.10`) para impedir incluso handshakes TCP desde `out_of_scope_net`.
- **Autenticación administrativa en `token-vault-hsm`:** los endpoints administrativos requieren **MFA (TOTP)** y contraseñas de **al menos 12 caracteres**.
- **Migraciones SQLite concurrentes en `token-vault-hsm`:** dado que `token-vault-hsm` ejecuta dos procesos `uvicorn` en paralelo (`:8443` público y `:8444` mTLS CDE) compartiendo `/data/vault.db`, toda migración `ALTER TABLE` de arranque debe usar `timeout=10.0` y capturar `sqlite3.OperationalError` (`duplicate column name`) para evitar condiciones de carrera al iniciar.
- **Revocación de tokens desde `out_of_scope_net`:** `merchant-app` nunca debe invocar directamente a `token-vault-hsm:8444`. Toda revocación de tokens `multi_use` (Card on File) debe enrutarse vía `iso-orchestrator` (`POST /tokens/revoke` → mTLS `POST /tokens/{token}/revoke`), que marca `revoked_at` en `vault_records` y bloquea futuras destokenizaciones con `403`.
