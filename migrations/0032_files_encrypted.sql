-- Storage : opt-in chiffrement. encrypted=true (défaut, rétro-compatible)
-- = blob AES-256-GCM illisible serveur ; encrypted=false = asset brut
-- (opt-in public : images produits/avatars) → transformations serveur
-- possibles (resize/WebP SIMD).
ALTER TABLE files ADD COLUMN IF NOT EXISTS encrypted BOOLEAN NOT NULL DEFAULT true;
