---
name: iso8583-frame-builder
description: "Construye, serializa, parsea y valida tramas binarias ISO 8583 (MTI, Bitmap 64/128 bits, LLVAR/LLLVAR, DE 11/37/39 y MAC DE 64/128). NO usar para mensajes XML ISO 20022, APIs JSON de merchant-app ni gestión de llaves HSM/TR-31."
---

# ISO 8583 Frame Builder

Guía operativa para construir, decodificar y validar tramas ISO 8583 en `services/issuer-simulator` y `services/iso-orchestrator`.

## Flujo de trabajo

1. **Consultar la tabla de campos:** revisa [references/de-table.md](references/de-table.md) para verificar formato (numérico, alfanumérico, binario), longitud fija o prefijo `LLVAR`/`LLLVAR` y obligatoriedad según el MTI (`0800`/`0810`, `0200`/`0210`, `0420`/`0430`).
2. **Validar o construir el Bitmap:** usa el script auxiliar para verificar los bits activos (64 o 128 bits):
   ```bash
   python .agents/skills/iso8583-frame-builder/scripts/bitmap_tool.py decode <HEX_BITMAP>
   python .agents/skills/iso8583-frame-builder/scripts/bitmap_tool.py encode 2 3 4 11 37 41 49 64
   ```
3. **Reglas invariantes de trama:**
   - MTI de 4 dígitos.
   - Si hay cualquier Data Element > 64 (ej. `DE 70`, `DE 90`, `DE 128`), el bit 1 del bitmap primario debe estar activo y el bitmap secundario (bits 65–128) debe estar presente.
   - En reversos `0420`/`0430`, preservar intactos `STAN` (`DE 11`) y `RRN` (`DE 37`) de la trama `0200` original.
   - Incluir `DE 39` en todas las respuestas (`0810`, `0210`, `0430`).
   - Calcular y adjuntar `MAC` en `DE 64` (bitmap de 64 bits) o `DE 128` (bitmap de 128 bits).
