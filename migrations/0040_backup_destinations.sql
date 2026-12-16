-- Destinations externes de sauvegarde (Enterprise) — Google Drive v1.
-- Le refresh token OAuth Google est scellé (AES-256-GCM, clé master).
CREATE TABLE IF NOT EXISTS backup_destinations (
    id                UUID PRIMARY KEY,
    kind              TEXT NOT NULL CHECK (kind IN ('gdrive')),
    name              TEXT NOT NULL,
    client_id         TEXT,
    client_secret_enc TEXT,
    refresh_token_enc TEXT,
    folder_id         TEXT,
    enabled           BOOLEAN NOT NULL DEFAULT true,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE backup_runs
    ADD COLUMN IF NOT EXISTS external_status TEXT,     -- pending | uploaded | failed
    ADD COLUMN IF NOT EXISTS external_location TEXT,   -- nom du fichier Drive
    ADD COLUMN IF NOT EXISTS destination_id UUID;
