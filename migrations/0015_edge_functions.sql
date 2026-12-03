-- Module EDGE FUNCTIONS (Cloud / Enterprise uniquement).
-- Fonctions JavaScript exécutées dans une sandbox Boa embarquée dans
-- corten-server : isolation par invocation, timeout strict, secrets
-- chiffrés AES-256-GCM par projet (HKDF-SHA256), et historique d'appels.

CREATE TABLE IF NOT EXISTS edge_functions (
    id                UUID PRIMARY KEY,
    project_id        UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    code              TEXT NOT NULL,
    version           INT NOT NULL DEFAULT 1,
    verify_jwt        BOOLEAN NOT NULL DEFAULT true,
    timeout_ms        INT NOT NULL DEFAULT 5000 CHECK (timeout_ms BETWEEN 100 AND 15000),
    secrets_sealed    TEXT,
    secret_keys       TEXT[] NOT NULL DEFAULT '{}'::text[],
    enabled           BOOLEAN NOT NULL DEFAULT true,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, name)
);

CREATE INDEX IF NOT EXISTS idx_edge_functions_project
    ON edge_functions (project_id, name);

CREATE TABLE IF NOT EXISTS edge_function_logs (
    id                UUID PRIMARY KEY,
    function_id       UUID NOT NULL REFERENCES edge_functions(id) ON DELETE CASCADE,
    project_id        UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    status_code       INT NOT NULL,
    duration_ms       INT NOT NULL,
    logs              JSONB NOT NULL DEFAULT '[]'::jsonb,
    error_message     TEXT,
    invoked_by        UUID,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_edge_fn_logs_fn_created
    ON edge_function_logs (function_id, created_at DESC);
