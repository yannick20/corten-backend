-- Double authentification développeur (2FA) : email + TOTP (Authenticator).
CREATE TABLE IF NOT EXISTS developer_mfa (
    developer_id UUID PRIMARY KEY REFERENCES developers(id) ON DELETE CASCADE,
    email_2fa_enabled BOOLEAN NOT NULL DEFAULT false,
    totp_secret_enc BYTEA,
    totp_enabled BOOLEAN NOT NULL DEFAULT false,
    pending_secret_enc BYTEA,
    mfa_code_hash TEXT,
    mfa_code_expires TIMESTAMPTZ,
    mfa_token_hash TEXT,
    mfa_token_expires TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
