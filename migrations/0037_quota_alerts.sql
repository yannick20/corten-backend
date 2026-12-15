-- Alerte « 80 % du quota quotidien » (V2) :
--  - préférence par projet (activée par défaut) ;
--  - quota_alerts : anti-spam — une seule notification par (projet,
--    ressource, jour), insérée atomiquement au moment de l'envoi.
ALTER TABLE projects ADD COLUMN IF NOT EXISTS quota_alert_enabled BOOLEAN NOT NULL DEFAULT true;

CREATE TABLE IF NOT EXISTS quota_alerts (
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    resource   TEXT NOT NULL,
    period     DATE NOT NULL,
    sent_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, resource, period)
);
