-- Sharding applicatif (V2) : documents, files, conversations/messages et
-- rules peuvent vivre sur des shards physiques distincts de la base globale
-- (projects, users). Une FK cross-base est impossible — l'intégrité
-- référentielle est déjà garantie par l'application : project_id provient
-- TOUJOURS d'une api_key authentifiée (isolation multi-tenant, tests
-- d'intrusion) et la suppression d'un projet purge ses données applicatives.
--
-- NB : users et devices restent dans la base globale (volumes bornés par
-- plan, lus par le worker push mono-pool) — leurs FK ne changent pas.
ALTER TABLE documents DROP CONSTRAINT IF EXISTS documents_project_id_fkey;
ALTER TABLE documents DROP CONSTRAINT IF EXISTS documents_owner_id_fkey;
ALTER TABLE files DROP CONSTRAINT IF EXISTS files_project_id_fkey;
ALTER TABLE files DROP CONSTRAINT IF EXISTS files_owner_id_fkey;
ALTER TABLE conversations DROP CONSTRAINT IF EXISTS conversations_project_id_fkey;
ALTER TABLE messages DROP CONSTRAINT IF EXISTS messages_project_id_fkey;
ALTER TABLE messages DROP CONSTRAINT IF EXISTS messages_conversation_id_fkey;
ALTER TABLE messages DROP CONSTRAINT IF EXISTS messages_sender_id_fkey;
ALTER TABLE rules DROP CONSTRAINT IF EXISTS rules_project_id_fkey;
