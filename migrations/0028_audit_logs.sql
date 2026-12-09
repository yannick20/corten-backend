-- Journal d'audit append-only : qui a fait quoi, quand, depuis où.
-- UPDATE/DELETE interdits au niveau base (rules INSTEAD NOTHING) — la
-- piste ne peut pas être réécrite même avec un accès SQL complet.
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY,
    developer_id UUID REFERENCES developers(id) ON DELETE SET NULL,
    project_id UUID,
    action TEXT NOT NULL,          -- 'auth.login', 'admin.plan.update', …
    target TEXT NOT NULL DEFAULT '',-- cible lisible (email, plan, doc…)
    ip TEXT NOT NULL DEFAULT '',
    success BOOLEAN NOT NULL DEFAULT true,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_developer ON audit_logs (developer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs (action, created_at DESC);

-- Append-only : UPDATE et DELETE deviennent des no-ops (idempotent).
DROP RULE IF EXISTS audit_logs_no_update ON audit_logs;
DROP RULE IF EXISTS audit_logs_no_delete ON audit_logs;
CREATE RULE audit_logs_no_update AS ON UPDATE TO audit_logs DO INSTEAD NOTHING;
CREATE RULE audit_logs_no_delete AS ON DELETE TO audit_logs DO INSTEAD NOTHING;
