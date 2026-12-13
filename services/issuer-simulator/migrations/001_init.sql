-- 1. Cuentas emisoras con saldo disponible y retenido
CREATE TABLE IF NOT EXISTS accounts (
    account_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    pan_token         TEXT NOT NULL UNIQUE,
    last4             CHAR(4) NOT NULL,
    currency          CHAR(3) NOT NULL DEFAULT 'USD',
    balance_minor     BIGINT NOT NULL CHECK (balance_minor >= 0),
    held_minor        BIGINT NOT NULL DEFAULT 0 CHECK (held_minor >= 0),
    status            TEXT NOT NULL CHECK (status IN ('ACTIVE', 'FROZEN', 'CLOSED')),
    created_at_utc    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Transacciones ISO 8583 (clave de idempotencia STAN + RRN + MTI)
CREATE TABLE IF NOT EXISTS transactions (
    tx_id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    stan              CHAR(6) NOT NULL,
    rrn               CHAR(12) NOT NULL,
    mti               CHAR(4) NOT NULL CHECK (mti IN ('0200', '0420')),
    uetr              UUID,
    account_id        UUID REFERENCES accounts(account_id),
    amount_minor      BIGINT NOT NULL CHECK (amount_minor > 0),
    currency          CHAR(3) NOT NULL,
    auth_code         CHAR(6),
    response_code     CHAR(2) NOT NULL,
    status            TEXT NOT NULL CHECK (status IN ('AUTHORIZED', 'DECLINED', 'REVERSED', 'ERROR')),
    mac_verified      BOOLEAN NOT NULL DEFAULT FALSE,
    original_tx_id    UUID REFERENCES transactions(tx_id),
    created_at_utc    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (stan, rrn, mti)
);

-- 3. Ledger inmutable de doble partida (auditoría financiera ACID)
CREATE TABLE IF NOT EXISTS ledger_entries (
    entry_id          BIGSERIAL PRIMARY KEY,
    tx_id             UUID NOT NULL REFERENCES transactions(tx_id),
    account_id        UUID NOT NULL REFERENCES accounts(account_id),
    entry_type        TEXT NOT NULL CHECK (entry_type IN ('DEBIT_HOLD', 'CREDIT_REVERSAL', 'SETTLE_DEBIT')),
    amount_minor      BIGINT NOT NULL CHECK (amount_minor > 0),
    balance_after     BIGINT NOT NULL,
    created_at_utc    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Configuración persistente de control (delay / mac_verifier)
CREATE TABLE IF NOT EXISTS simulator_controls (
    id                INT PRIMARY KEY CHECK (id = 1),
    delay_ms          INT NOT NULL DEFAULT 0 CHECK (delay_ms >= 0),
    mac_verifier_on   BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at_utc    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO simulator_controls (id, delay_ms, mac_verifier_on) VALUES (1, 0, TRUE)
ON CONFLICT (id) DO NOTHING;

CREATE INDEX IF NOT EXISTS idx_tx_stan_rrn ON transactions (stan, rrn);
CREATE INDEX IF NOT EXISTS idx_ledger_tx ON ledger_entries (tx_id);
