-- Cycle de vie des projets :
--   - status 'archived' : projet sans trafic depuis 30 jours (auto-archive
--     périodique) ou archivé manuellement — libère le slot du plan Free
--     (5 projets actifs max) mais reste restaurable.
--   - last_activity_at : mis à jour par la consolidation d'usage (60 s) ;
--     initialisé à created_at (un projet jamais utilisé vieillit aussi).

ALTER TABLE projects
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'archived')),
    ADD COLUMN IF NOT EXISTS last_activity_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_projects_dev_status
    ON projects (developer_id, status);
