-- Abonnés à la newsletter / flux des releases Corten (public).
-- Idempotent : un e-mail déjà abonné est simplement réactivé.

CREATE TABLE IF NOT EXISTS newsletter_subscribers (
    id          UUID PRIMARY KEY,
    email       TEXT NOT NULL,
    source      TEXT NOT NULL DEFAULT 'changelog',
    unsubscribed_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (email)
);

CREATE INDEX IF NOT EXISTS idx_newsletter_active
    ON newsletter_subscribers (created_at DESC)
    WHERE unsubscribed_at IS NULL;
