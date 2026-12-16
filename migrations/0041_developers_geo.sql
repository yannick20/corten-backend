-- Pays / ville du développeur (inscription console).
ALTER TABLE developers
    ADD COLUMN IF NOT EXISTS country TEXT,
    ADD COLUMN IF NOT EXISTS city TEXT;
