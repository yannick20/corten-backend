-- In-App Messaging (V2) : campagnes ciblées affichées dans l'app du user
-- (cartes/bannières), sans permission notifications. Tables shardées
-- (project_id), cohérent avec 0029/0030.
CREATE TABLE IF NOT EXISTS inapp_campaigns (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL,
    name TEXT NOT NULL,
    -- Déclencheur : {"type":"app_open"} ou {"type":"event","collection":"orders","op":"created"}
    trigger JSONB NOT NULL DEFAULT '{"type":"app_open"}'::jsonb,
    -- Audience : {"all":true} ou {"user_ids":[...]}
    audience JSONB NOT NULL DEFAULT '{"all":true}'::jsonb,
    -- Contenu : {title, body, cta_label?, cta_url?, layout:"card"|"banner"|"modal"}
    content JSONB NOT NULL,
    -- Nombre max d'affichages PAR utilisateur (0 = illimité)
    frequency_cap INT NOT NULL DEFAULT 1,
    active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_inapp_campaigns_project ON inapp_campaigns (project_id, active);

-- Impressions/clics : une ligne par (campaign, user) — sert au plafond
-- de fréquence ET aux stats console.
CREATE TABLE IF NOT EXISTS inapp_impressions (
    id UUID PRIMARY KEY,
    project_id UUID NOT NULL,
    campaign_id UUID NOT NULL REFERENCES inapp_campaigns(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    impression_count INT NOT NULL DEFAULT 1,
    clicked BOOLEAN NOT NULL DEFAULT false,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_inapp_impression ON inapp_impressions (campaign_id, user_id);
CREATE INDEX IF NOT EXISTS idx_inapp_impressions_project ON inapp_impressions (project_id, last_seen_at DESC);
