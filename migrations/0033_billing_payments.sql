-- Facturation (V2) : paiements Mobile Money (SoftPay) pour les
-- abonnements console. Table GLOBALE (developers/billing, pas shardée).
CREATE TABLE IF NOT EXISTS billing_payments (
    id UUID PRIMARY KEY,
    developer_id UUID NOT NULL REFERENCES developers(id) ON DELETE CASCADE,
    project_id UUID REFERENCES projects(id) ON DELETE SET NULL,
    plan_code TEXT NOT NULL,
    amount FLOAT8 NOT NULL,
    currency TEXT NOT NULL DEFAULT 'XOF',
    country TEXT NOT NULL,
    network TEXT NOT NULL,
    phone TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    provider_payment_id TEXT,       -- id SoftPay (9c3f2a10-…)
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','succeeded','failed')),
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    paid_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_billing_dev ON billing_payments (developer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_billing_provider ON billing_payments (provider_payment_id);
