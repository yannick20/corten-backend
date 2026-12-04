-- KYC : champs étendus (Particulier / Entreprise).
-- Documents (RCCM, NUI, SCIEN/SCIET, selfie) = file_id du STORAGE (chiffrés).

ALTER TABLE kyc_developers
    ADD COLUMN IF NOT EXISTS full_name TEXT,
    ADD COLUMN IF NOT EXISTS phone TEXT,
    ADD COLUMN IF NOT EXISTS id_number TEXT,
    ADD COLUMN IF NOT EXISTS selfie_file_id UUID,
    ADD COLUMN IF NOT EXISTS company_email TEXT,
    ADD COLUMN IF NOT EXISTS company_nui_number TEXT,
    ADD COLUMN IF NOT EXISTS company_scien_sciet_number TEXT,
    ADD COLUMN IF NOT EXISTS company_rccm_doc_id UUID,
    ADD COLUMN IF NOT EXISTS company_nui_doc_id UUID,
    ADD COLUMN IF NOT EXISTS company_scien_sciet_doc_id UUID,
    ADD COLUMN IF NOT EXISTS responsible_name TEXT,
    ADD COLUMN IF NOT EXISTS responsible_phone TEXT;
