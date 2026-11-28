-- Comptes liés OAuth (cahier §2.2 : Google et Sign in with Apple en V1).
-- Un utilisateur peut lier plusieurs fournisseurs à terme ; en V1 un
-- compte OAuth est rattaché à un utilisateur créé à la première connexion
-- (password_hash reste NULL : cf. mcd.md, provider + hash nullable).
CREATE TABLE oauth_identities (
    id              UUID PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_id      UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    provider        TEXT NOT NULL CHECK (provider IN ('google', 'apple')),
    -- Identifiant stable côté fournisseur (Google "sub" / Apple "sub")
    provider_uid    TEXT NOT NULL,
    -- Email renvoyé par le fournisseur (peut différer de users.email)
    provider_email  TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Un compte fournisseur = un utilisateur PAR projet
    UNIQUE (project_id, provider, provider_uid)
);
CREATE INDEX idx_oauth_user ON oauth_identities(user_id);
