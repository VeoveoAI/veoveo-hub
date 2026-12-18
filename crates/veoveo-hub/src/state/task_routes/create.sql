-- The unique source tuple arbitrates concurrent projections; the loser keeps the
-- winner's route.
WITH inserted AS (
INSERT INTO hub.task_route (
    id, tenant, owner, profile, server, source_task_id, authority_digest,
    owner_kind, owner_issuer, owner_subject, invocation_mode, initiator, delegation_id,
    data_labels, created_at, expires_at, delegated_caller, deployment, composition,
    parent_server, parent_deployment, parent_task
)
VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19,
    $20, $21, $22
)
ON CONFLICT (server, deployment, source_task_id, owner, profile) DO NOTHING
RETURNING *
)
INSERT INTO hub.task_observation (
    id, tenant, owner, profile, server, deployment, source_task_id,
    owner_kind, owner_issuer, owner_subject, invocation_mode, initiator, data_labels,
    created_at, expires_at, database, installed, parent, client, request_id, trace_id, reported_session
)
SELECT r.id, r.tenant, r.owner, r.profile, r.server, r.deployment, $23::uuid,
       r.owner_kind, r.owner_issuer, r.owner_subject, r.invocation_mode, r.initiator, r.data_labels,
       r.created_at, r.expires_at, i.database, $24::bool AND i.deployment IS NULL, parent.id,
       $25, $26, $27, $28
FROM inserted AS r
LEFT JOIN hub.instance AS i ON i.deployment = r.deployment
LEFT JOIN hub.task_route AS parent ON parent.tenant = r.tenant AND parent.owner = r.owner
    AND parent.profile = r.profile AND parent.owner_kind = r.owner_kind
    AND parent.owner_issuer = r.owner_issuer AND parent.owner_subject = r.owner_subject
    AND parent.initiator IS NOT DISTINCT FROM r.initiator
    AND parent.server = r.parent_server AND parent.deployment = r.parent_deployment
    AND parent.source_task_id = r.parent_task
