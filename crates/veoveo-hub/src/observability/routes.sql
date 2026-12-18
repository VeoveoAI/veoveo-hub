-- A bounded keyset seek precedes presentation lookups. The exact remaining count
-- scans the same scoped relation independently, in the same statement snapshot.
WITH visible AS NOT MATERIALIZED (
    SELECT r.*
    FROM hub.task_observation AS r
    WHERE r.tenant = $1 AND r.profile = $2
      AND ($3::text IS NULL OR (
        r.owner = $20::uuid AND r.owner_kind = $4 AND r.owner_issuer = $5
        AND r.owner_subject = $6 AND r.initiator = $3
        AND r.invocation_mode IN ('direct', 'delegated')
      ))
      AND ($7::text IS NULL OR r.owner = $21::uuid OR r.initiator = $7)
      AND ($8::text IS NULL OR r.id = $8)
      AND ($9::text IS NULL OR r.server = $9)
      AND r.data_labels <@ $10::text[]
      AND (r.created_at, r.id) < (coalesce($11::timestamptz, 'infinity'::timestamptz), coalesce($12::text, ''))
      AND ($14::text IS NULL OR EXISTS (
        SELECT 1 FROM hub.task_observation AS selected_parent
        WHERE selected_parent.tenant = $1 AND selected_parent.id = r.parent AND selected_parent.id = $14
          AND selected_parent.owner = r.owner AND selected_parent.profile = r.profile
          AND selected_parent.owner_kind = r.owner_kind AND selected_parent.owner_issuer = r.owner_issuer
          AND selected_parent.owner_subject = r.owner_subject
          AND selected_parent.initiator IS NOT DISTINCT FROM r.initiator
          AND selected_parent.data_labels <@ $10::text[]
      ))
      AND r.created_at >= coalesce($15::timestamptz, '-infinity'::timestamptz)
      AND r.created_at < coalesce($16::timestamptz, 'infinity'::timestamptz)
      AND ($17::text IS NULL OR r.trace_id = $17)
      AND ($18::text IS NULL OR (r.reported_session = $18 AND r.client = $19))
), page AS MATERIALIZED (
    SELECT * FROM visible ORDER BY created_at DESC, id DESC LIMIT $13
), count_remaining AS (
    SELECT count(*) AS remaining_count FROM visible
)
-- All inputs, output data, status messages and credentials stay outside the projection.
SELECT r.id AS "id!", p.principal_key AS "owner!", r.owner_kind AS "owner_kind!",
       r.owner_issuer AS "owner_issuer!", r.owner_subject AS "owner_subject!", r.initiator,
       r.invocation_mode AS "invocation_mode!", r.server AS "server!", r.deployment AS "deployment!", r.source_task_id,
       r.created_at AS "created_at!", r.expires_at AS "expires_at!", r.data_labels AS "data_labels!",
       r.database, r.installed AS "installed!", parent.id AS "parent?",
       r.client, r.request_id, r.trace_id, r.reported_session,
       EXISTS (SELECT 1 FROM hub.task_route AS live WHERE live.tenant = $1 AND live.id = r.id AND live.expires_at > now()) AS "route_retained!",
       count_remaining.remaining_count AS "remaining_count!"
FROM page AS r
JOIN identity.principal AS p ON p.id = r.owner AND p.tenant = $1
LEFT JOIN hub.task_observation AS parent ON parent.id = r.parent AND parent.tenant = $1
    AND parent.owner = r.owner AND parent.profile = r.profile AND parent.owner_kind = r.owner_kind
    AND parent.owner_issuer = r.owner_issuer AND parent.owner_subject = r.owner_subject
    AND parent.initiator IS NOT DISTINCT FROM r.initiator AND parent.data_labels <@ $10::text[]
CROSS JOIN count_remaining
ORDER BY r.created_at DESC, r.id DESC
