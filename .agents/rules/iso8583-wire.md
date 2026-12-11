---
trigger: glob
globs: "**/issuer-simulator/**, **/iso-orchestrator/**, **/*8583*.py"
---

# Reglas de formato de trama ISO 8583

Todo código que construya, parsee, valide o enrute mensajes ISO 8583 debe cumplir estrictamente:

- **MTI (Message Type Indicator):** siempre de **4 dígitos** numéricos (ej. `0800`/`0810`, `0200`/`0210`, `0420`/`0430`).
- **Bitmap:** soporte explícito para **Bitmap primario de 64 bits** y **Bitmap secundario de 128 bits** (activado mediante el bit 1 del bitmap primario cuando existan Data Elements > 64).
- **Campos de longitud variable:** respetar estrictamente prefijos **LLVAR** (2 dígitos de longitud) y **LLLVAR** (3 dígitos de longitud) tanto en serialización como en deserialización.
- **Preservación en reversos (`0420`/`0430`):** ante cualquier reverso (incluido timeout), preservar sin alteración el **`STAN` (`DE 11`)** y el **`RRN` (`DE 37`)** de la transacción original (`0200`).
- **Código de respuesta:** toda respuesta (`0810`, `0210`, `0430`) debe incluir obligatoriamente **`DE 39`** (Response Code).
- **Integridad criptográfica (MAC):** cálculo y verificación obligatoria de **MAC** en **`DE 64`** (mensajes de 64 bits) o **`DE 128`** (mensajes de 128 bits) antes de aceptar o procesar una trama.
