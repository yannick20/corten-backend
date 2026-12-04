-- Documents console (KYC : pièces d'identité, selfie, RCCM, NUI, SCIEN/SCIET).
-- Niveau développeur (pas de projet) — chiffrés AES-256-GCM.

CREATE TABLE IF NOT EXISTS console_documents (
    id            UUID PRIMARY KEY,
    developer_id  UUID NOT NULL REFERENCES developers(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    size_bytes    BIGINT NOT NULL,
    mime_type     TEXT NOT NULL,
    s3_key        TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_console_documents_dev
    ON console_documents (developer_id, created_at DESC);

-- Les documents KYC sont uploadés via la console (niveau développeur) :
-- les FK de kyc_developers pointent vers console_documents (et non files).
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
