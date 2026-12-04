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

-- Les documents KYC sont désormais uploadés via la CONSOLE (niveau
-- développeur) : les FK document_* pointent vers console_documents
-- et non vers files (projects). ON DELETE SET NULL conservé.
ALTER TABLE kyc_developers
    DROP CONSTRAINT IF EXISTS kyc_developers_document_front_id_fkey,
    DROP CONSTRAINT IF EXISTS kyc_developers_document_back_id_fkey;

ALTER TABLE kyc_developers
    ADD CONSTRAINT kyc_developers_document_front_id_fkey
        FOREIGN KEY (document_front_id) REFERENCES console_documents(id) ON DELETE SET NULL,
    ADD CONSTRAINT kyc_developers_document_back_id_fkey
        FOREIGN KEY (document_back_id) REFERENCES console_documents(id) ON DELETE SET NULL,
    ADD CONSTRAINT kyc_developers_selfie_file_id_fkey
        FOREIGN KEY (selfie_file_id) REFERENCES console_documents(id) ON DELETE SET NULL,
    ADD CONSTRAINT kyc_developers_company_rccm_doc_id_fkey
        FOREIGN KEY (company_rccm_doc_id) REFERENCES console_documents(id) ON DELETE SET NULL,
    ADD CONSTRAINT kyc_developers_company_nui_doc_id_fkey
        FOREIGN KEY (company_nui_doc_id) REFERENCES console_documents(id) ON DELETE SET NULL,
    ADD CONSTRAINT kyc_developers_company_scien_sciet_doc_id_fkey
        FOREIGN KEY (company_scien_sciet_doc_id) REFERENCES console_documents(id) ON DELETE SET NULL;
