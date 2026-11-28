-- Migration initiale : schéma Corten v1 (cf. mcd.md)
-- Clés primaires en UUID v7 (générées par l'application, ordre chronologique).

-- Compte de la console (développeur utilisant Corten)
CREATE TABLE developers (
    id              UUID PRIMARY KEY,
    email           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    name            TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE projects (
    id              UUID PRIMARY KEY,
    developer_id    UUID NOT NULL REFERENCES developers(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    api_key_hash    TEXT NOT NULL,           -- jamais la clé en clair
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
    -- le plan d'un projet vient de son abonnement actif (subscriptions)
);
CREATE INDEX idx_projects_developer ON projects(developer_id);

-- Règles de sécurité : une par collection (identifiant = projet + collection)
CREATE TABLE rules (
    project_id      UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    collection      TEXT NOT NULL,
    encrypted       BOOLEAN NOT NULL DEFAULT false,
    rule_text       TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, collection)
);

-- Utilisateurs finaux des apps clientes (isolés PAR projet)
CREATE TABLE users (
    id              UUID PRIMARY KEY,
    project_id      UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    email           TEXT NOT NULL,
    password_hash   TEXT,                    -- NULL si OAuth uniquement
    provider        TEXT NOT NULL DEFAULT 'password',  -- password|google|apple
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, email)               -- email unique PAR projet
);
CREATE INDEX idx_users_project ON users(project_id);

-- Documents (cœur de la plateforme)
CREATE TABLE documents (
    id              UUID PRIMARY KEY,
    project_id      UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    collection      TEXT NOT NULL,
    data            JSONB NOT NULL,          -- chiffré si rules.encrypted
    owner_id        UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- L'index doit TOUJOURS commencer par project_id (multi-tenant)
CREATE INDEX idx_docs_tenant ON documents(project_id, collection, updated_at DESC);
CREATE INDEX idx_docs_owner  ON documents(project_id, owner_id);

-- Appareils pour le push
CREATE TABLE devices (
    id              UUID PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    platform        TEXT NOT NULL CHECK (platform IN ('ios', 'android', 'web')),
    push_token      BYTEA NOT NULL,          -- chiffré (AES-GCM, clé projet)
    app_id          TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (platform, app_id, user_id)
);

-- Refresh tokens (sessions)
CREATE TABLE refresh_tokens (
    id              UUID PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash      TEXT NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked_at      TIMESTAMPTZ
);
CREATE INDEX idx_refresh_user ON refresh_tokens(user_id);

-- Messagerie
CREATE TABLE conversations (
    id              UUID PRIMARY KEY,
    project_id      UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    participants    JSONB NOT NULL,          -- [user_id, ...] (>= 2)
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_conv_project ON conversations(project_id);

CREATE TABLE messages (
    id              UUID PRIMARY KEY,
    project_id      UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    conversation_id UUID NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    sender_id       UUID NOT NULL REFERENCES users(id),
    data            JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_msg_conv ON messages(conversation_id, created_at);

-- Offres commerciales et leurs limites (les valeurs vivent ici, pas dans le code)
CREATE TABLE plans (
    code                TEXT PRIMARY KEY,      -- free | pro | business | enterprise
    reset_period        TEXT NOT NULL DEFAULT 'monthly' CHECK (reset_period IN ('daily', 'monthly')),
    max_requests        BIGINT NOT NULL,
    max_documents       BIGINT NOT NULL,
    max_storage_bytes   BIGINT NOT NULL,
    max_users           BIGINT NOT NULL,
    max_pushes          BIGINT NOT NULL,
    max_ws_connections  INTEGER NOT NULL,
    max_doc_bytes       INTEGER NOT NULL,
    price_monthly_cents INTEGER NOT NULL DEFAULT 0,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Rattachement projet → plan (historisé)
CREATE TABLE subscriptions (
    id              UUID PRIMARY KEY,
    project_id      UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    plan_code       TEXT NOT NULL REFERENCES plans(code),
    status          TEXT NOT NULL DEFAULT 'active',  -- active|canceled|past_due
    period_start    TIMESTAMPTZ NOT NULL,
    period_end      TIMESTAMPTZ NOT NULL,
    canceled_at     TIMESTAMPTZ,
    activated_by    TEXT NOT NULL DEFAULT 'manual',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Un seul abonnement actif par projet
CREATE UNIQUE INDEX idx_sub_active ON subscriptions(project_id)
    WHERE status = 'active';

-- Historique de consommation : free = une ligne par JOUR (reset minuit UTC),
-- pro/business = par mois.
CREATE TABLE usage_counters (
    project_id      UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    period          DATE NOT NULL,
    requests        BIGINT NOT NULL DEFAULT 0,
    documents       BIGINT NOT NULL DEFAULT 0,
    storage_bytes   BIGINT NOT NULL DEFAULT 0,
    pushes          BIGINT NOT NULL DEFAULT 0,
    users           BIGINT NOT NULL DEFAULT 0,
    ws_peak         INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (project_id, period)
);

-- Fichiers (les octets sont dans MinIO, chiffrés côté application)
CREATE TABLE files (
    id              UUID PRIMARY KEY,
    project_id      UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    owner_id        UUID REFERENCES users(id) ON DELETE SET NULL,
    name            TEXT NOT NULL,
    size_bytes      BIGINT NOT NULL,
    mime_type       TEXT NOT NULL,
    is_public       BOOLEAN NOT NULL DEFAULT false,
    s3_key          TEXT NOT NULL UNIQUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Données initiales : les plans (cf. cahier des charges §2.2)
INSERT INTO plans (code, reset_period, max_requests, max_documents, max_storage_bytes,
                   max_users, max_pushes, max_ws_connections, max_doc_bytes, price_monthly_cents)
VALUES
    ('free',      'daily',   100000,    10000, 1073741824,     5000,      1000,   200, 262144,      0),
    ('pro',       'monthly', 50000000,  1000000, 107374182400, 500000,   1000000, 10000, 1048576,  2500),
    ('business',  'monthly', 200000000, 10000000, 1099511627776, 5000000, 5000000, 50000, 1048576, 9900),
    ('enterprise','monthly', 999999999, 999999999, 999999999999, 999999999, 999999999, 999999, 1048576, 0);
