-- Check the authoritative source tuple in the route's known deployment database.
SELECT task_type, status, progress, created_at, updated_at, started_at, completed_at
FROM tasks.task
WHERE id = $1 AND deployment = $2 AND server = $3 AND tenant = $4
  AND owner_principal = $5 AND surface = $6 AND owner_kind = $7
  AND owner_issuer = $8 AND owner_subject = $9
  AND data_labels <@ $10::text[]
  AND data_labels <@ $11::text[] AND $11::text[] <@ data_labels
