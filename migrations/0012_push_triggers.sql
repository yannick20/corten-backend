-- Déclencheurs de push par règle (cahier §2.5 : « déclenchement par règles »).
-- Un déclencheur par collection : quand un document de la collection est
-- créé/modifié, un job push (source='rule') est déposé pour le propriétaire.
-- La pseudo-collection `conversations` couvre les nouveaux messages
-- (ex. du cahier des charges) — cible : les participants (hors émetteur).
CREATE TABLE push_triggers (
    id             UUID PRIMARY KEY,
    project_id     UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    collection     TEXT NOT NULL,
    event          TEXT NOT NULL CHECK (event IN ('created', 'updated', 'any')),
    title_template TEXT NOT NULL,
    body_template  TEXT NOT NULL,
    enabled        BOOLEAN NOT NULL DEFAULT true,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, collection)
);
