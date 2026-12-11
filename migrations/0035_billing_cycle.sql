-- Cycle de facturation : mensuel ou annuel (−20%).
ALTER TABLE billing_payments ADD COLUMN IF NOT EXISTS billing_cycle TEXT NOT NULL DEFAULT 'monthly';
