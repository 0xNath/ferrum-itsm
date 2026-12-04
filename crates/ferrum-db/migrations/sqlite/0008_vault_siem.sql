-- Ephemeral AEAD Vault secrets (burn-after-reading + 2-person break-glass) and SIEM Legal Holds (SQLite).

CREATE TABLE IF NOT EXISTS vault_secrets (
    id TEXT PRIMARY KEY,
    entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    entity_path TEXT NOT NULL,
    label TEXT NOT NULL,
    linked_ticket_id TEXT,
    linked_ci_id TEXT,
    owner_id TEXT NOT NULL REFERENCES users(id),
    ciphertext BLOB,
    nonce BLOB,
    require_second_approver INTEGER NOT NULL DEFAULT 0,
    approved_by TEXT REFERENCES users(id),
    approved_at TEXT,
    burned_by TEXT REFERENCES users(id),
    burned_at TEXT,
    expires_at TEXT NOT NULL,
    rotation_due_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vault_secrets_entity_created ON vault_secrets(entity_path, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_vault_secrets_expires ON vault_secrets(expires_at);

CREATE TABLE IF NOT EXISTS siem_legal_holds (
    audit_seq INTEGER PRIMARY KEY,
    entity_path TEXT NOT NULL,
    reason TEXT NOT NULL,
    placed_by TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_siem_legal_holds_entity ON siem_legal_holds(entity_path, created_at DESC);
