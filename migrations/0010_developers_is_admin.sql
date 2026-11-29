-- Revue KYC : acte admin console. Un développeur peut être admin de la
-- plateforme (équipe Corten) — drapeau simple, activation manuelle en V1
-- (pas d'endpoint d'auto-promotion évidemment).
ALTER TABLE developers
    ADD COLUMN is_admin BOOLEAN NOT NULL DEFAULT false;
