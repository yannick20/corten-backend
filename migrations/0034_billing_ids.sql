-- Wizard de souscription : clés provider (pays/réseaux SASPay = UUIDs)
-- + Idempotency-Key (anti-doublon en cas de timeout réseau).
ALTER TABLE billing_payments ADD COLUMN IF NOT EXISTS idempotency_key UUID;
ALTER TABLE billing_payments ADD COLUMN IF NOT EXISTS country_id TEXT;
ALTER TABLE billing_payments ADD COLUMN IF NOT EXISTS network_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_billing_idempotency ON billing_payments (idempotency_key);
