-- veoveo: unbounded (cancelling a Task reaches every child Task its calls created, each of which its server started for that call)
-- The unexpired routes of the caller's Tasks on one profile that name one Task as the
-- Task their creating call came from.
SELECT
    r.id,
    r.tenant AS "tenant: TenantId",
    r.owner AS "owner: PrincipalId",
    r.profile,
    r.server,
    r.deployment,
    r.composition,
    r.source_task_id,
    r.authority_digest,
    p.principal_key AS owner_key,
    r.owner_kind AS "owner_kind: PrincipalKind",
    r.owner_issuer,
    r.owner_subject,
    r.invocation_mode,
    r.initiator,
    r.delegation_id,
    r.data_labels,
    r.expires_at
FROM hub.task_route AS r
JOIN identity.principal AS p ON p.id = r.owner AND p.tenant = r.tenant
WHERE r.parent_server = $1 AND r.parent_deployment = $2 AND r.parent_task = $3
    AND r.owner = $4 AND r.profile = $5 AND r.tenant = $6 AND r.expires_at > $7
ORDER BY r.created_at, r.id
