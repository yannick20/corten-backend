-- Recovery codes 2FA : codes de secours à usage unique (10 par défaut),
-- hashés (SHA-256) — jamais stockés en clair. Consommés à la connexion
-- quand le développeur perd son Authenticator.
ALTER TABLE developer_mfa ADD COLUMN IF NOT EXISTS recovery_hashes JSONB NOT NULL DEFAULT '[]'::jsonb;
