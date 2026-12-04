-- Demandes de contact / Enterprise (formulaire /contact du site, public).
-- Le numéro de ticket est généré côté serveur et renvoyé à l'expéditeur.

CREATE TABLE IF NOT EXISTS contact_inquiries (
    id            UUID PRIMARY KEY,
    ticket_number TEXT NOT NULL UNIQUE,
    topic         TEXT NOT NULL,
    full_name     TEXT NOT NULL,
    work_email    TEXT NOT NULL,
    company       TEXT NOT NULL,
    scale         TEXT,
    deployment    TEXT,
    message       TEXT NOT NULL,
    nda_requested BOOLEAN NOT NULL DEFAULT false,
    status        TEXT NOT NULL DEFAULT 'new',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_contact_inquiries_created
    ON contact_inquiries (created_at DESC);
