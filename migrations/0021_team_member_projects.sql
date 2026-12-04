-- Projets assignés aux membres d'équipe confirmés.
-- Le propriétaire a accès à TOUS les projets par défaut (aucune ligne) ;
-- cette table ne stocke que les accès explicites des membres invités.

CREATE TABLE IF NOT EXISTS team_member_projects (
    id         UUID PRIMARY KEY,
    member_id  UUID NOT NULL REFERENCES team_members(id) ON DELETE CASCADE,
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_team_member_projects_unique
    ON team_member_projects (member_id, project_id);

CREATE INDEX IF NOT EXISTS idx_team_member_projects_member
    ON team_member_projects (member_id);
