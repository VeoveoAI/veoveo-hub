-- Execution participants are only those within the exact visible Task scope.
SELECT r.server, r.deployment, count(*) AS "tasks!"
FROM hub.task_observation AS r
WHERE r.tenant = $1 AND r.profile = $2
  AND ($3::text IS NULL OR (
    r.owner = $13::uuid AND r.owner_kind = $4 AND r.owner_issuer = $5
    AND r.owner_subject = $6 AND r.initiator = $3
    AND r.invocation_mode IN ('direct', 'delegated')
  ))
  AND r.data_labels <@ $7::text[]
  AND ($8::text IS NULL OR r.server = $8)
  AND ($9::text IS NULL OR position(lower($9) IN lower(r.server)) > 0
       OR position(lower($9) IN r.deployment::text) > 0)
  AND (r.server, r.deployment) > (coalesce($10::text, ''), coalesce($11::uuid, '00000000-0000-0000-0000-000000000000'::uuid))
GROUP BY r.server, r.deployment
ORDER BY r.server, r.deployment
LIMIT $12
