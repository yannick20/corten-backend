-- Photo de profil développeur : référence le document console uploadé
-- (chiffré AES-256-GCM, clé HKDF par développeur). Servi déchiffré via
-- GET /console/profile/avatar.

ALTER TABLE profil_developers
    ADD COLUMN IF NOT EXISTS avatar_file_id UUID REFERENCES console_documents(id) ON DELETE SET NULL;
