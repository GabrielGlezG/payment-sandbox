---
trigger: glob
globs: "**/iso-orchestrator/**, **/*.xsd, **/*.xml"
---

# Reglas de mensajería ISO 20022 (XML / CBPR+)

Todo manejo de mensajes ISO 20022 en `iso-orchestrator` o archivos `.xsd`/`.xml` debe cumplir estrictamente:

- **Envolvente obligatoria:** todo mensaje debe incluir el **Business Application Header (`head.001`)** junto con el bloque **`<Document>`** del mensaje de negocio.
- **Validación XSD:** validar sintaxis y estructura contra los **esquemas XSD oficiales** antes de traducir, procesar o enrutar cualquier mensaje; rechazar en la entrada cualquier documento inválido.
- **Trazabilidad `UETR`:** el **`UETR` (UUID v4)** debe mantenerse **inalterado** a lo largo de toda la cadena de mensajería (`pain.001` → `pacs.008` → `pacs.002` / `pacs.004` / `camt.053` / `camt.054`).
- **Direcciones estructuradas:** toda dirección postal (`PstlAdr`) debe incluir como mínimo los elementos estructurados **`<TwnNm>`** (ciudad/localidad) y **`<Ctry>`** (código de país ISO 3166-1 alfa-2).
