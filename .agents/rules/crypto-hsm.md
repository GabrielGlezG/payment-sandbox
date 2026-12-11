---
trigger: model_decision
description: "Reglas de criptografía, gestión de llaves HSM/TR-31, TLS entre servicios y autenticación administrativa en token-vault-hsm."
---

# Reglas de Criptografía y Seguridad HSM

Al diseñar o modificar componentes criptográficos, manejo de llaves, comunicaciones entre servicios o endpoints administrativos de `token-vault-hsm`:

- **Separación KEK/DEK:** mantener separación estricta entre **Key Encryption Keys (KEK)** y **Data Encryption Keys (DEK)**; nunca usar la misma llave para cifrar datos y envolver otras llaves.
- **Bloques de llaves:** representar e intercambiar llaves simétricas mediante bloques simulados estilo **TR-31 / AKB** con su encabezado de atributos y uso permitido.
- **Cero secretos hardcodeados:** prohibido incluir llaves criptográficas, tokens maestros, semillas TOTP o contraseñas *hardcodeadas* en código fuente o configuración versionada; inyectar mediante variables de entorno o secretos en tiempo de ejecución.
- **TLS entre servicios:** toda comunicación de red entre microservicios (especialmente hacia/desde `token-vault-hsm`) debe realizarse sobre **TLS**.
- **Autenticación administrativa en `token-vault-hsm`:** los endpoints administrativos requieren **MFA (TOTP)** y contraseñas de **al menos 12 caracteres**.
