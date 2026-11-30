-- Module PUSH V1 : file de jobs + credentials par projet.

-- File de notifications (workers internes V1, Redis V2 — arch. §5).
-- SKIP LOCKED au dispatch : résiste au multi-instances sans changement.
CREATE TABLE push_jobs (
    id          UUID PRIMARY KEY,
    project_id  UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id     UUID REFERENCES users(id) ON DELETE SET NULL,
    -- api (POST /v1/push) | rule (déclenché par le messaging V2)
    source      TEXT NOT NULL DEFAULT 'api' CHECK (source IN ('api', 'rule')),
    title       TEXT NOT NULL,
    body        TEXT NOT NULL,
    data        JSONB NOT NULL DEFAULT '{}',
    status      TEXT NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'sent', 'failed', 'invalid_token')),
    attempts    INTEGER NOT NULL DEFAULT 0,
    last_error  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    sent_at     TIMESTAMPTZ
);
CREATE INDEX idx_push_jobs_pending ON push_jobs(created_at)
    WHERE status = 'pending';

-- Credentials push PAR PROJET — chaque développeur apporte les siens
-- (cahier §2.5, self-hosted : ses propres comptes APNs/FCM/VAPID).
-- Secrets chiffrés applicativement (AES-256-GCM, clé projet) avant INSERT.
CREATE TABLE push_credentials (
    project_id              UUID PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    -- APNs (iOS) : clé .p8 + identifiants Apple
    apns_p8_encrypted       BYTEA,          -- contenu .p8 chiffré
    apns_key_id             TEXT,
    apns_team_id            TEXT,
    apns_sandbox            BOOLEAN NOT NULL DEFAULT false,
    -- FCM (Android) : JSON service account chiffré
    fcm_service_account_encrypted BYTEA,
    -- Web Push : paire VAPID ECDH P-256 (publique en clair, privée chiffrée)
    vapid_public            TEXT,           -- base64url, sert au Service Worker
    vapid_private_encrypted BYTEA,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Web Push : l'abonnement navigateur n'est pas un simple token —
-- endpoint + clés de chiffrement par abonnement.
ALTER TABLE devices
    ADD COLUMN endpoint TEXT,        -- URL du push service (fcm/xmpp/web)
    ADD COLUMN keys JSONB;           -- {p256dh, auth} — non chiffré (clés
                                     -- publiques éphémères du navigateur)
