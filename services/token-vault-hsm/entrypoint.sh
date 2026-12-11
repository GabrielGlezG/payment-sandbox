#!/bin/sh
set -e

CERT_FILE="${VAULT_TLS_CERT:-/certs/cert.pem}"
KEY_FILE="${VAULT_TLS_KEY:-/certs/key.pem}"

if [ ! -f "$CERT_FILE" ] || [ ! -f "$KEY_FILE" ]; then
    mkdir -p "$(dirname "$CERT_FILE")" "$(dirname "$KEY_FILE")"
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "$KEY_FILE" \
        -out "$CERT_FILE" \
        -days 365 \
        -subj "/CN=token-vault-hsm/O=payment-sandbox-cde" \
        -addext "subjectAltName=DNS:token-vault-hsm,DNS:localhost,IP:127.0.0.1"
fi

exec uvicorn app.main:app \
    --host 0.0.0.0 \
    --port "${VAULT_PORT:-8443}" \
    --ssl-keyfile "$KEY_FILE" \
    --ssl-certfile "$CERT_FILE"
