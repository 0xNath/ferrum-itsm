-- Ephemeral AEAD Vault secrets (burn-after-reading + 2-person break-glass) and SIEM Legal Holds (PostgreSQL).

CREATE TABLE IF NOT EXISTS vault_secrets (
    id UUID PRIMARY KEY,
    entity_id UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    entity_path TEXT NOT NULL,
    label TEXT NOT NULL,
    linked_ticket_id UUID,
    linked_ci_id UUID,
    owner_id UUID NOT NULL REFERENCES users(id),
    ciphertext BYTEA,
    nonce BYTEA,
    require_second_approver BOOLEAN NOT NULL DEFAULT FALSE,
    approved_by UUID REFERENCES users(id),
    approved_at TIMESTAMPTZ,
    burned_by UUID REFERENCES users(id),
    burned_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    rotation_due_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vault_secrets_entity_created ON vault_secrets(entity_path, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_vault_secrets_expires ON vault_secrets(expires_at);

CREATE TABLE IF NOT EXISTS siem_legal_holds (
    audit_seq BIGINT PRIMARY KEY,
    entity_path TEXT NOT NULL,
    reason TEXT NOT NULL,
    placed_by UUID NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_siem_legal_holds_entity ON siem_legal_holds(entity_path, created_at DESC);
