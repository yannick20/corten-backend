-- Traçabilité des sessions (refresh tokens) pour la liste d'appareils
-- et la révocation ciblée (cahier §2.2 « gestion des sessions :
-- révocation, liste des appareils »).
ALTER TABLE refresh_tokens
    -- Horodatage de création (absent du schéma initial)
    ADD COLUMN created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Libellé lisible envoyé par le client au login ("Chrome • macOS")
    ADD COLUMN device_name   TEXT,
    -- web | ios | android | server — utile aussi pour le module PUSH
    ADD COLUMN platform     TEXT,
    -- Dernière utilisation : rotation et refresh mettent à jour
    ADD COLUMN last_used_at TIMESTAMPTZ;

-- Index pour lister les sessions actives d'un utilisateur
CREATE INDEX idx_refresh_active_by_user
    ON refresh_tokens(user_id, created_at DESC)
    WHERE revoked_at IS NULL;
