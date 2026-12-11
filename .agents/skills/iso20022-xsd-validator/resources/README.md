# Esquemas XSD Oficiales ISO 20022

Descarga desde [iso20022.org/iso20022-message-definitions](https://www.iso20022.org/iso20022-message-definitions) los archivos `.xsd` oficiales para los siguientes conjuntos de mensajes y guárdalos en este directorio (`resources/`):

- `head.001` — Business Application Header (BAH)
- `pain.001` — Customer Credit Transfer Initiation
- `pacs.008` — FI to FI Customer Credit Transfer
- `pacs.002` — FI to FI Payment Status Report
- `pacs.004` — Payment Return
- `camt.053` — Bank to Customer Statement
- `camt.054` — Bank to Customer Debit/Credit Notification

> **Nota:** `iso20022.org` bloquea descargas automatizadas (HTTP 403). Descarga los paquetes XSD desde un navegador web o copia los `.xsd` aprobados por tu esquema de pagos en esta carpeta antes de ejecutar la validación estricta.
