-- Read one caller's sign-in clients for the exact issuer and resource; the
-- ordered client identifier permits a bounded distinct read without a table scan.
CREATE INDEX refresh_family_actor_clients ON hub.refresh_family
    (tenant, principal_id, protected_resource, authorization_server, oauth_client_id);

-- Execution participants are grouped and paged within one tenant and profile.
CREATE INDEX task_observation_servers ON hub.task_observation
    (tenant, profile, server, deployment);
