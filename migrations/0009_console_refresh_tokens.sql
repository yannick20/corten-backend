-- Sessions console (niveau 1 : développeurs).
-- Table DÉDIÉE : refresh_tokens référence users (niveau 2) — jamais
-- mélanger les deux niveaux d'identité.
CREATE TABLE console_refresh_tokens (
    id              UUID PRIMARY KEY,
    developer_id    UUID NOT NULL REFERENCES developers(id) ON DELETE CASCADE,
    token_hash      TEXT NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked_at      TIMESTAMPTZ,
    device_name     TEXT,
    platform        TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_console_refresh_active
    ON console_refresh_tokens(developer_id, created_at DESC)
    WHERE revoked_at IS NULL;
