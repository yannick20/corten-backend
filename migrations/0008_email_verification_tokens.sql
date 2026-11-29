-- Console niveau 1 : vérification d'e-mail des développeurs.
-- Même mécanique que password_reset_tokens : opaque, hashé SHA-256,
-- à usage unique, courte durée (24 h).
CREATE TABLE email_verification_tokens (
    id          UUID PRIMARY KEY,
    developer_id UUID NOT NULL REFERENCES developers(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,                    -- usage unique
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_evt_developer ON email_verification_tokens(developer_id)
    WHERE used_at IS NULL;
