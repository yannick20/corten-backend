-- Enterprise (V2) : SSO OIDC console + sauvegardes managées.
-- Modules compilés avec les features Cargo `enterprise-sso` /
-- `managed-backups` — absents du binaire Community.
CREATE TABLE IF NOT EXISTS sso_configs (
    id                 UUID PRIMARY KEY,
    owner_id           UUID NOT NULL REFERENCES developers(id) ON DELETE CASCADE,
    issuer             TEXT NOT NULL,           -- ex. https://idp.acme.com (discovery OIDC)
    client_id          TEXT NOT NULL,
    client_secret_enc  TEXT NOT NULL,           -- scellé AES-256-GCM (clé master)
    allowed_domains    TEXT[] NOT NULL DEFAULT '{}',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (owner_id)
);

CREATE TABLE IF NOT EXISTS backup_runs (
    id          UUID PRIMARY KEY,
    project_id  UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    status      TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running','succeeded','failed')),
    documents   BIGINT NOT NULL DEFAULT 0,
    size_bytes  BIGINT NOT NULL DEFAULT 0,
    location    TEXT NOT NULL,
    last_error  TEXT
);
CREATE INDEX IF NOT EXISTS idx_backup_runs_project ON backup_runs (project_id, started_at DESC);
