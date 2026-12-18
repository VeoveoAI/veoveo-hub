-- Operational metadata survives route expiry, independently of dispatch authority.
CREATE TABLE hub.task_observation (
    id text PRIMARY KEY CHECK (id ~ '^gtr_[A-Za-z0-9_-]{43}$'),
    tenant uuid NOT NULL REFERENCES identity.tenant (id),
    owner uuid NOT NULL REFERENCES identity.principal (id),
    profile text NOT NULL CHECK (profile <> ''),
    server text NOT NULL CHECK (server <> ''),
    deployment uuid NOT NULL,
    source_task_id uuid,
    owner_kind text NOT NULL CHECK (owner_kind IN ('user', 'service')),
    owner_issuer text NOT NULL CHECK (owner_issuer <> ''),
    owner_subject text NOT NULL CHECK (owner_subject <> ''),
    invocation_mode text NOT NULL CHECK (invocation_mode IN ('direct', 'delegated', 'automated')),
    initiator text,
    data_labels text[] NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    database text CHECK (database ~ '^[a-z0-9_]{1,63}$'),
    installed boolean NOT NULL,
    parent text CHECK (parent ~ '^gtr_[A-Za-z0-9_-]{43}$'),
    client text,
    request_id text,
    trace_id text CHECK (trace_id ~ '^[0-9a-f]{32}$'),
    reported_session text CHECK (reported_session ~ '^sha256:[0-9a-f]{64}$'),
    CHECK (created_at < expires_at)
);
CREATE INDEX task_observation_scope ON hub.task_observation (tenant, profile, created_at DESC, id DESC);
CREATE INDEX task_observation_owner ON hub.task_observation (owner);
CREATE INDEX task_observation_parent ON hub.task_observation (parent) WHERE parent IS NOT NULL;
CREATE INDEX task_observation_trace ON hub.task_observation (tenant, profile, trace_id) WHERE trace_id IS NOT NULL;
COMMENT ON TABLE hub.task_observation IS
    'Retention: for the life of the installation. Read-only metadata, without dispatch or delegation authority.';

-- At rollout, currently retained routes have known metadata but no historical
-- client/session/request evidence. Only a typed durable UUID may survive here.
INSERT INTO hub.task_observation (
    id, tenant, owner, profile, server, deployment, source_task_id,
    owner_kind, owner_issuer, owner_subject, invocation_mode, initiator, data_labels,
    created_at, expires_at, database, installed, parent
)
SELECT r.id, r.tenant, r.owner, r.profile, r.server, r.deployment,
       CASE WHEN r.source_task_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
            THEN r.source_task_id::uuid END,
       r.owner_kind, r.owner_issuer, r.owner_subject, r.invocation_mode, r.initiator, r.data_labels,
       r.created_at, r.expires_at, i.database, false, parent.id
FROM hub.task_route AS r
LEFT JOIN hub.instance AS i ON i.deployment = r.deployment
LEFT JOIN hub.task_route AS parent ON parent.tenant = r.tenant AND parent.owner = r.owner
    AND parent.profile = r.profile AND parent.owner_kind = r.owner_kind
    AND parent.owner_issuer = r.owner_issuer AND parent.owner_subject = r.owner_subject
    AND parent.initiator IS NOT DISTINCT FROM r.initiator
    AND parent.server = r.parent_server AND parent.deployment = r.parent_deployment
    AND parent.source_task_id = r.parent_task
WHERE r.expires_at > now();
