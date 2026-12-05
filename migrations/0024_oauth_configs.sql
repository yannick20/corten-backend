-- Configuration OAuth PAR PROJET (V2 : console).
-- Chaque projet déclare ses client_id/client_secret par fournisseur ;
-- le secret est chiffré AES-256-GCM avec la clé du projet (crypto::seal_bytes).
-- À défaut de config projet, le backend retombe sur les variables
-- d'environnement d'instance (CORTEN_OAUTH_*).
CREATE TABLE IF NOT EXISTS oauth_configs (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,              -- google | apple | github
    client_id TEXT NOT NULL,
    client_secret_enc BYTEA NOT NULL,    -- chiffré (clé projet)
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, provider)
);
