-- Workers PUSH extraits (V2) : statut 'redis' pour les jobs publiés dans
-- le stream Redis corten:push:queue — audités en base, ignorés par le
-- dispatcher PG (qui ne prend que status='pending').
ALTER TABLE push_jobs DROP CONSTRAINT push_jobs_status_check;
ALTER TABLE push_jobs
  ADD CONSTRAINT push_jobs_status_check
  CHECK (status = ANY (ARRAY['pending'::text, 'redis'::text, 'sent'::text,
                             'failed'::text, 'invalid_token'::text]));
