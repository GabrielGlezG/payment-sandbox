#!/usr/bin/env sh
set -eu

CERT_DIR="${TLS_CERT_DIR:-/app/certs}"
CERT_FILE="${TLS_CERT_FILE:-${CERT_DIR}/cert.pem}"
KEY_FILE="${TLS_KEY_FILE:-${CERT_DIR}/key.pem}"

mkdir -p "${CERT_DIR}"

if [ ! -f "${CERT_FILE}" ] || [ ! -f "${KEY_FILE}" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "${KEY_FILE}" \
    -out "${CERT_FILE}" \
    -days 365 \
    -subj "/CN=iso-orchestrator/O=payment-sandbox/OU=CDE" \
    -addext "subjectAltName=DNS:iso-orchestrator,DNS:localhost,IP:127.0.0.1"
fi

exec uvicorn app.main:app \
  --host "${ISO_ORCHESTRATOR_HOST:-0.0.0.0}" \
  --port "${ISO_ORCHESTRATOR_PORT:-8002}" \
  --ssl-certfile "${CERT_FILE}" \
  --ssl-keyfile "${KEY_FILE}"
