-- Module CRON JOBS & SCHEDULED TASKS (Community + Cloud).
-- Planification par expression cron standard (5 champs UTC),
-- exécution distribuée sécurisée via SELECT ... FOR UPDATE SKIP LOCKED,
-- cibles HTTP webhook ou Edge Function (Cloud), et historique cron_runs.

CREATE TABLE IF NOT EXISTS cron_jobs (
    id                UUID PRIMARY KEY,
    project_id        UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    schedule          TEXT NOT NULL,
    target_type       TEXT NOT NULL CHECK (target_type IN ('http', 'function')),
    target_url        TEXT,
    target_function   TEXT,
    http_method       TEXT NOT NULL DEFAULT 'POST',
    headers_sealed    TEXT,
    payload           JSONB NOT NULL DEFAULT '{}'::jsonb,
    timeout_ms        INT NOT NULL DEFAULT 10000 CHECK (timeout_ms BETWEEN 500 AND 30000),
    max_retries       INT NOT NULL DEFAULT 3 CHECK (max_retries BETWEEN 0 AND 5),
    enabled           BOOLEAN NOT NULL DEFAULT true,
    next_run_at       TIMESTAMPTZ NOT NULL,
    last_run_at       TIMESTAMPTZ,
    last_status       TEXT CHECK (last_status IS NULL OR last_status IN ('success', 'failed')),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, name)
);

CREATE INDEX IF NOT EXISTS idx_cron_jobs_due
    ON cron_jobs (next_run_at)
    WHERE enabled = true;

CREATE TABLE IF NOT EXISTS cron_runs (
    id                UUID PRIMARY KEY,
    job_id            UUID NOT NULL REFERENCES cron_jobs(id) ON DELETE CASCADE,
    project_id        UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    status            TEXT NOT NULL CHECK (status IN ('running', 'success', 'failed')),
    attempt           INT NOT NULL DEFAULT 1,
    http_status       INT,
    duration_ms       INT,
    response_preview  TEXT,
    error_message     TEXT,
    started_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at       TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_cron_runs_job_started
    ON cron_runs (job_id, started_at DESC);
