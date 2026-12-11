-- Rééquilibrage de shards (V2) : le placement d'un tenant devient éditable.
-- shard_id = NULL → placement historique (hash % N) — rétro-compatible v1.4.0.
-- shard_status/shard_target : suivi de la migration d'un tenant
-- (idle → copying → switching → idle) pilotée par l'admin.
ALTER TABLE projects ADD COLUMN IF NOT EXISTS shard_id INT;
ALTER TABLE projects ADD COLUMN IF NOT EXISTS shard_status TEXT NOT NULL DEFAULT 'idle';
ALTER TABLE projects ADD COLUMN IF NOT EXISTS shard_target INT;
