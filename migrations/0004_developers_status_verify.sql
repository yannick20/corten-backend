-- Statut et vérification du compte développeur (console)
ALTER TABLE developers
    -- pending | active | suspended : cycle de vie du compte console
    ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'suspended')),
    -- Vérification e-mail (token consommé au clic sur le lien) :
    -- le compte est inutilisable pour créer des projets tant que false.
    ADD COLUMN verify_compte BOOLEAN NOT NULL DEFAULT false;

-- Les comptes existants (dev) restent utilisables
UPDATE developers SET status = 'active', verify_compte = true;
