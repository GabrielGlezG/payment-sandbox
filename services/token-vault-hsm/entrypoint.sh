#!/usr/bin/env sh
set -eu

CERT_FILE="${TLS_CERT_FILE:-/certs/token-vault-hsm.crt}"
KEY_FILE="${TLS_KEY_FILE:-/certs/token-vault-hsm.key}"
CA_FILE="${TLS_CA_FILE:-/certs/ca.crt}"
PUBLIC_PORT="${VAULT_PUBLIC_PORT:-8443}"
CDE_MTLS_PORT="${VAULT_CDE_MTLS_PORT:-8444}"
CDE_BIND_HOST="${VAULT_CDE_BIND_HOST:-0.0.0.0}"

if [ ! -f "$CERT_FILE" ] || [ ! -f "$KEY_FILE" ] || [ ! -f "$CA_FILE" ]; then
  echo "ERROR: Missing TLS/CA certificates in /certs (expected ca.crt, token-vault-hsm.crt, token-vault-hsm.key)" >&2
  exit 1
fi

# Listener 1 (Public/Out-of-Scope HTTPS): /health, /embed/*, /tokenize only
uvicorn app.main:public_app \
  --host 0.0.0.0 \
  --port "$PUBLIC_PORT" \
  --ssl-keyfile "$KEY_FILE" \
  --ssl-certfile "$CERT_FILE" &
PUB_PID=$!

# Listener 2 (CDE mTLS CERT_REQUIRED): bound ONLY to cde_net IP
uvicorn app.main:app \
  --host "$CDE_BIND_HOST" \
  --port "$CDE_MTLS_PORT" \
  --ssl-keyfile "$KEY_FILE" \
  --ssl-certfile "$CERT_FILE" \
  --ssl-ca-certs "$CA_FILE" \
  --ssl-cert-reqs 2 &
CDE_PID=$!

trap 'kill "$PUB_PID" "$CDE_PID" 2>/dev/null || true' INT TERM
wait "$PUB_PID" "$CDE_PID"
