-- Profils développeurs : données personnelles/entreprise complémentaires
-- du compte console (developers). Séparé de `developers` pour le droit à
-- l'effacement : supprimer un profil n'efface pas le compte de connexion.
CREATE TABLE profil_developers (
    id                  UUID PRIMARY KEY,
    developer_id        UUID NOT NULL UNIQUE REFERENCES developers(id) ON DELETE CASCADE,
    full_name           TEXT,
    company             TEXT,
    country             TEXT,                    -- code ISO 3166-1 alpha-2
    phone               TEXT,
    avatar_url          TEXT,
    bio                 TEXT,
    website             TEXT,
    timezone            TEXT,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_profil_developers_developer ON profil_developers(developer_id);

-- KYC développeurs : vérification d'identité (obligatoire avant d'activer
-- la facturation des plans payants — Stripe V2, cahier §2.2).
CREATE TABLE kyc_developers (
    id                  UUID PRIMARY KEY,
    developer_id        UUID NOT NULL UNIQUE REFERENCES developers(id) ON DELETE CASCADE,
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'in_review', 'verified', 'rejected')),
    -- Type de compte : individuel ou entreprise
    account_type        TEXT NOT NULL DEFAULT 'individual'
                        CHECK (account_type IN ('individual', 'company')),
    -- Documents fournis (URLs vers fichiers chiffrés dans files)
    document_type       TEXT,                    -- passport | id_card | driver_license
    document_front_id   UUID REFERENCES files(id) ON DELETE SET NULL,
    document_back_id    UUID REFERENCES files(id) ON DELETE SET NULL,
    -- Entreprise (si account_type = 'company')
    company_name        TEXT,
    company_reg_number  TEXT,                    -- SIREN, EIN… selon pays
    company_vat_number  TEXT,
    -- Adresse déclarée
    address_line1       TEXT,
    address_line2      TEXT,
    city                TEXT,
    postal_code         TEXT,
    country             TEXT,                    -- code ISO 3166-1 alpha-2
    -- Décision de vérification
    rejection_reason    TEXT,
    reviewed_at         TIMESTAMPTZ,
    reviewed_by         TEXT,                    -- id admin console (V2)
    submitted_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at          TIMESTAMPTZ,             -- re-vérification périodique
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_kyc_developers_developer ON kyc_developers(developer_id);
CREATE INDEX idx_kyc_developers_status ON kyc_developers(status);

-- Un développeur ne peut activer un abonnement payant qu'avec un KYC vérifié
-- (contrainte applicative ; la console vérifie avant l'upgrade).
