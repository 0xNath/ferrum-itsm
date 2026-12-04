-- OIDC identities (stable issuer + subject key, never matched by username/email)
-- and provenance of role assignments so SSO sync only touches SSO-managed rows.
CREATE TABLE IF NOT EXISTS user_identities (
    provider TEXT NOT NULL,
    subject TEXT NOT NULL,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL,
    last_login_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (provider, subject)
);

CREATE INDEX IF NOT EXISTS idx_user_identities_user ON user_identities(user_id);

ALTER TABLE role_assignments ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'local';
