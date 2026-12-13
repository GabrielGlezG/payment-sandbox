#!/usr/bin/env sh
set -eu

CERT_FILE="${TLS_CERT_FILE:-/certs/iso-orchestrator.crt}"
KEY_FILE="${TLS_KEY_FILE:-/certs/iso-orchestrator.key}"
HOST="${ISO_ORCHESTRATOR_HOST:-0.0.0.0}"
PORT="${ISO_ORCHESTRATOR_PORT:-8002}"

if [ ! -f "$CERT_FILE" ] || [ ! -f "$KEY_FILE" ]; then
  echo "ERROR: Missing CA-signed TLS certificates in /certs (iso-orchestrator.crt/key)" >&2
  exit 1
fi

exec uvicorn app.main:app \
  --host "$HOST" \
  --port "$PORT" \
  --ssl-keyfile "$KEY_FILE" \
  --ssl-certfile "$CERT_FILE"
