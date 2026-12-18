-- All inputs, output data, status messages and credentials stay outside the projection.
SELECT r.id, p.principal_key AS "owner!", r.owner_kind, r.owner_issuer, r.owner_subject, r.initiator,
       r.invocation_mode, r.server, r.deployment, r.source_task_id,
       r.created_at, r.expires_at, r.data_labels, r.database, r.installed, parent.id AS "parent?",
       r.client, r.request_id, r.trace_id, r.reported_session,
       EXISTS (SELECT 1 FROM hub.task_route AS live WHERE live.id = r.id AND live.expires_at > now()) AS "route_retained!",
       count(*) OVER () AS "remaining_count!"
FROM hub.task_observation AS r
JOIN identity.principal AS p ON p.id = r.owner AND p.tenant = r.tenant
JOIN identity.tenant AS t ON t.id = r.tenant
LEFT JOIN hub.task_observation AS parent ON parent.id = r.parent AND parent.tenant = r.tenant
    AND parent.owner = r.owner AND parent.profile = r.profile AND parent.owner_kind = r.owner_kind
    AND parent.owner_issuer = r.owner_issuer AND parent.owner_subject = r.owner_subject
    AND parent.initiator IS NOT DISTINCT FROM r.initiator AND parent.data_labels <@ $10::text[]
WHERE t.slug = $1 AND r.profile = $2
  AND ($3::text IS NULL OR (
    p.principal_key = $3 AND r.owner_kind = $4 AND r.owner_issuer = $5
    AND r.owner_subject = $6 AND r.initiator = $3
    AND r.invocation_mode IN ('direct', 'delegated')
  ))
  AND ($7::text IS NULL OR p.principal_key = $7 OR r.initiator = $7)
  AND ($8::text IS NULL OR r.id = $8)
  AND ($9::text IS NULL OR r.server = $9)
  AND r.data_labels <@ $10::text[]
  AND ($11::timestamptz IS NULL OR (r.created_at, r.id) < ($11, $12))
  AND ($14::text IS NULL OR parent.id = $14)
  AND ($15::timestamptz IS NULL OR r.created_at >= $15)
  AND ($16::timestamptz IS NULL OR r.created_at < $16)
  AND ($17::text IS NULL OR r.trace_id = $17)
  AND ($18::text IS NULL OR (r.reported_session = $18 AND r.client = $19))
ORDER BY r.created_at DESC, r.id DESC
LIMIT $13
