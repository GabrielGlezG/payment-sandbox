#!/usr/bin/env sh
set -eu

CERTS_DIR="${1:-./certs}"
mkdir -p "${CERTS_DIR}"

# 1. Root CA (internal only; ca.key must never be mounted into runtime services)
if [ ! -f "${CERTS_DIR}/ca.crt" ] || [ ! -f "${CERTS_DIR}/ca.key" ]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "${CERTS_DIR}/ca.key"
  openssl req -x509 -new -nodes -key "${CERTS_DIR}/ca.key" -sha256 -days 3650 \
    -subj "/CN=payment-sandbox-root-ca/O=PaymentSandbox/C=CL" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "${CERTS_DIR}/ca.crt"
fi

issue_cert() {
  NAME="$1"
  SANS="$2"
  EKU="$3"

  EXT_FILE="${CERTS_DIR}/${NAME}.ext"
  cat > "${EXT_FILE}" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=${EKU}
subjectAltName=${SANS}
EOF

  openssl ecparam -name prime256v1 -genkey -noout -out "${CERTS_DIR}/${NAME}.key"
  openssl req -new -key "${CERTS_DIR}/${NAME}.key" \
    -subj "/CN=${NAME}/O=PaymentSandbox/C=CL" \
    -out "${CERTS_DIR}/${NAME}.csr"
  openssl x509 -req -in "${CERTS_DIR}/${NAME}.csr" \
    -CA "${CERTS_DIR}/ca.crt" -CAkey "${CERTS_DIR}/ca.key" -CAcreateserial \
    -out "${CERTS_DIR}/${NAME}.crt" -days 365 -sha256 -extfile "${EXT_FILE}"
  rm -f "${CERTS_DIR}/${NAME}.csr" "${EXT_FILE}"
  chmod 644 "${CERTS_DIR}/${NAME}.crt" "${CERTS_DIR}/${NAME}.key"
}

issue_cert "waf" "DNS:localhost,DNS:waf,IP:127.0.0.1" "serverAuth"
issue_cert "ops-dashboard" "DNS:localhost,DNS:ops-dashboard,IP:127.0.0.1" "serverAuth,clientAuth"
issue_cert "token-vault-hsm" "DNS:localhost,DNS:token-vault-hsm,DNS:vault.local,IP:127.0.0.1" "serverAuth,clientAuth"
issue_cert "iso-orchestrator" "DNS:localhost,DNS:iso-orchestrator,IP:127.0.0.1" "serverAuth,clientAuth"
issue_cert "issuer-simulator" "DNS:issuer-simulator,DNS:localhost,IP:127.0.0.1" "serverAuth,clientAuth"
issue_cert "issuer-db" "DNS:issuer-db" "serverAuth"
issue_cert "e2e-client" "DNS:iso-orchestrator,DNS:localhost" "clientAuth"
issue_cert "merchant-app" "DNS:merchant-app" "clientAuth"

chmod 644 "${CERTS_DIR}/ca.crt"
echo "PKI generated successfully in ${CERTS_DIR}"
