-- Known user/service principals only, including the caller and configured clients.
WITH known AS (
    SELECT p.principal_key AS principal, p.kind, p.display_name, false AS signed_in,
           true AS recorded, false AS configured
    FROM identity.principal AS p
    JOIN identity.tenant AS t ON t.id = p.tenant
    WHERE t.slug = $1
    UNION ALL
    SELECT principal, 'user', display_name, true, false, false
    FROM hub.person WHERE tenant = $1
    UNION ALL
    SELECT principal, 'service', display_name, false, false, true
    FROM unnest($5::text[], $6::text[]) AS c(principal, display_name)
    UNION ALL
    SELECT $7::text, $8::text, $9::text, false, false, false
)
SELECT principal AS "principal!", min(kind) AS "kind!",
       coalesce(max(display_name) FILTER (WHERE signed_in),
                max(display_name) FILTER (WHERE configured), max(display_name)) AS "display_name!",
       bool_or(signed_in) AS "signed_in!", bool_or(recorded) AS "recorded!",
       bool_or(configured) AS "configured!"
FROM known
WHERE ($2::text IS NULL OR principal = $2)
  AND ($3::text IS NULL OR principal > $3)
GROUP BY principal
HAVING count(DISTINCT kind) = 1
   AND ($10::text IS NULL OR position(lower($10) IN lower(principal)) > 0
        OR position(lower($10) IN lower(coalesce(max(display_name) FILTER (WHERE signed_in),
                   max(display_name) FILTER (WHERE configured), max(display_name)))) > 0)
ORDER BY principal
LIMIT $4
