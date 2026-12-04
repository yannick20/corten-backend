-- Membres d'équipe (niveau développeur) — Équipe & Accès dans la Console.
-- Le propriétaire est implicite (le compte développeur lui-même) ; cette
-- table stocke uniquement les membres invités.

CREATE TABLE IF NOT EXISTS team_members (
    id         UUID PRIMARY KEY,
    owner_id   UUID NOT NULL REFERENCES developers(id) ON DELETE CASCADE,
    email      TEXT NOT NULL,
    role       TEXT NOT NULL CHECK (role IN ('admin', 'developer', 'viewer')),
    status     TEXT NOT NULL DEFAULT 'invited' CHECK (status IN ('invited', 'active')),
    invited_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_team_members_owner_email
    ON team_members (owner_id, email);

CREATE INDEX IF NOT EXISTS idx_team_members_owner
    ON team_members (owner_id, invited_at DESC);
