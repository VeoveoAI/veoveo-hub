use super::*;
use crate::test_store as fixture;

pub(crate) fn draft() -> HubTaskRouteDraft {
    let subject = crate::mcp::task_ownership_tests::subject();
    HubTaskRouteDraft {
        tenant: subject.authority.tenant.clone(),
        profile: HubProfileId::parse("admin").unwrap(),
        server: ServerSlug::parse("upstream-a").unwrap(),
        deployment: deployment(1),
        execution: capture().context(),
        source_task_id: "opaque-provider-task/one".into(),
        authority_digest: Sha256Digest::from_bytes([0xa; 32]),
        ownership: HubTaskOwnership::from_invocation(&subject.actor, &subject.authority),
        ttl_ms: Some(60_000),
        delegated_caller: None,
        parent: None,
        observation: TaskAttribution::default(),
    }
}

fn deployment(index: u8) -> DeploymentId {
    DeploymentId::parse(format!("019a5b30-0000-7000-8000-{index:012}")).unwrap()
}

fn capture() -> veoveo_hub_sdk::ResolvedComposition {
    veoveo_hub_sdk::ResolvedComposition::new(
        [
            ("upstream-a", deployment(1)),
            ("another-server", deployment(2)),
        ]
        .into_iter()
        .map(|(slug, deployment)| {
            (
                ServerSlug::parse(slug).unwrap(),
                veoveo_hub_sdk::ResolvedComponent::Deployment { deployment },
            )
        })
        .collect(),
    )
}

/// The tenant of [`draft`]'s route.
fn input_tenant() -> veoveo_types::TenantId {
    draft().tenant
}

/// Task routes reference the tenant the active configuration defines.
pub(crate) async fn database() -> fixture::TestDb {
    let db = fixture::TestDb::new().await;
    let input = draft();
    crate::test_catalog::publish_tenant(&crate::store::HubStore::new(db.a.clone()), &input.tenant)
        .await;
    let store = crate::store::HubStore::new(db.a.clone());
    store.retain_composition(&capture()).await.unwrap();
    for (slug, deployment) in [
        ("upstream-a", deployment(1)),
        ("another-server", deployment(2)),
        ("upstream-a", deployment(4)),
    ] {
        use veoveo_hub_sdk::registration::{
            AuthorizationDeclaration, ClientMetadata, RegistrationDeclaration, ServerEndpoint,
            ServerVersion, StorageBinding,
        };
        let key = veoveo_hub_sdk::registration::statement::ServerKeyPair::generate().unwrap();
        let metadata = ClientMetadata::new(
            key.public_key().clone(),
            RegistrationDeclaration {
                deployment,
                slug: ServerSlug::parse(slug).unwrap(),
                uri_scheme: veoveo_types::ResourceScheme::parse(slug).unwrap(),
                endpoint: ServerEndpoint::new(
                    url::Url::parse(&format!("https://{slug}.example/mcp")).unwrap(),
                )
                .unwrap(),
                version: ServerVersion::new("0.1.0").unwrap(),
                surfaces: None,
            },
            AuthorizationDeclaration {
                permissions: Vec::new(),
                requirements: Default::default(),
                uses: Vec::new(),
                calls_hub: false,
            },
        )
        .unwrap();
        let storage = StorageBinding::SharedLogicalSchema {
            server: ServerSlug::parse(slug).unwrap(),
        };
        let thumbprint = metadata.key().thumbprint();
        sqlx::query_file!(
            "src/state/task_routes/tests/deployment.sql",
            deployment.as_uuid(),
            slug,
            thumbprint.as_str(),
            serde_json::to_value(&metadata).unwrap(),
            serde_json::to_value(storage).unwrap()
        )
        .execute(db.a.pool())
        .await
        .unwrap();
    }
    db
}

#[tokio::test]
async fn concurrent_projection_and_retry_reuse_one_route_without_extending_retention() {
    let db = database().await;
    let left = HubState::new(db.a.clone());
    let right = HubState::new(db.b.clone());
    let input = draft();
    let replies = futures::future::join_all((0..12).map(|i| {
        let state = if i % 2 == 0 { &left } else { &right };
        state.create_task_route(input.clone())
    }))
    .await
    .into_iter()
    .map(Result::unwrap)
    .collect::<Vec<_>>();
    let (canonical, route) = &replies[0];
    for (id, row) in &replies {
        assert_eq!(id, canonical);
        assert_eq!(row.expires_at, route.expires_at);
    }
    let mut retry = input.clone();
    retry.ttl_ms = Some(120_000);
    let (same, retained) = right.create_task_route(retry).await.unwrap();
    assert_eq!(&same, canonical);
    assert_eq!(retained.expires_at, route.expires_at);
    assert!(
        left.task_route(canonical, &input_tenant())
            .await
            .unwrap()
            .is_some()
    );
    // A lookup reads only the caller's tenant.
    let other = veoveo_types::TenantId::parse("other-tenant").unwrap();
    assert!(left.task_route(canonical, &other).await.unwrap().is_none());
    let routes = sqlx::query_file_scalar!("src/state/task_routes/tests/count.sql")
        .fetch_one(db.a.pool())
        .await
        .unwrap();
    assert_eq!(routes, 1);
}

#[tokio::test]
async fn changed_authority_or_expired_routes_cannot_be_rebound_by_an_upstream_retry() {
    let db = database().await;
    let state = HubState::new(db.a.clone());
    let input = draft();
    let (canonical, original) = state.create_task_route(input.clone()).await.unwrap();
    let mut authority = input.clone();
    authority.authority_digest = Sha256Digest::from_bytes([0xb; 32]);
    let mut labels = input.clone();
    labels.ownership.data_labels.clear();
    for altered in [authority, labels] {
        assert!(state.create_task_route(altered).await.is_err());
        let current = state
            .task_route(&canonical, &input_tenant())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.authority_digest, original.authority_digest);
        assert_eq!(current.expires_at, original.expires_at);
    }
    sqlx::query_file!(
        "src/state/task_routes/tests/expire.sql",
        canonical.as_str(),
        Utc::now() - TimeDelta::seconds(1),
    )
    .execute(db.a.pool())
    .await
    .unwrap();
    assert!(state.create_task_route(input.clone()).await.is_err());
    assert!(
        state
            .task_route(&canonical, &input_tenant())
            .await
            .unwrap()
            .is_none()
    );
    let mut another = input.clone();
    another.server = ServerSlug::parse("another-server").unwrap();
    another.deployment = deployment(2);
    let (independent, _) = state.create_task_route(another).await.unwrap();
    assert_ne!(canonical, independent);
    let mut overflow = input;
    overflow.source_task_id = "another-task".into();
    overflow.ttl_ms = Some(i64::MAX as u64);
    assert!(state.create_task_route(overflow).await.is_err());
}

#[tokio::test]
async fn retention_deletes_expired_routes_in_batches_and_keeps_live_ones() {
    let db = database().await;
    let state = HubState::new(db.a.clone());
    let mut expired = Vec::new();
    for index in 0..3 {
        let mut input = draft();
        input.source_task_id = format!("expired-task/{index}");
        expired.push(state.create_task_route(input).await.unwrap().0);
    }
    let mut live = draft();
    live.source_task_id = "live-task".into();
    let (live, _) = state.create_task_route(live).await.unwrap();
    for canonical in &expired {
        sqlx::query_file!(
            "src/state/task_routes/tests/expire.sql",
            canonical.as_str(),
            Utc::now() - TimeDelta::seconds(1),
        )
        .execute(db.a.pool())
        .await
        .unwrap();
    }
    let batch = veoveo_store::MaintenanceBatch::new(2).unwrap();
    let pruned = state
        .prune_expired_task_routes(Utc::now(), batch)
        .await
        .unwrap();
    assert_eq!((pruned.rows, pruned.batches), (3, 2));
    let routes = sqlx::query_file_scalar!("src/state/task_routes/tests/count.sql")
        .fetch_one(db.a.pool())
        .await
        .unwrap();
    assert_eq!(routes, 1);
    assert!(
        state
            .task_route(&live, &input_tenant())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn stored_routes_keep_their_owner_provenance_and_labels() {
    let db = database().await;
    let state = HubState::new(db.a.clone());
    let subject = crate::mcp::task_ownership_tests::subject();
    let (canonical, created) = state.create_task_route(draft()).await.unwrap();
    let read = state
        .task_route(&canonical, &input_tenant())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.ownership, created.ownership);
    assert!(read.ownership.allows(&subject.actor, &subject.authority));
    let mut unlabeled = subject.actor.clone();
    unlabeled.data_labels.clear();
    assert!(!read.ownership.allows(&unlabeled, &subject.authority));
    assert_eq!(
        read.owner,
        deterministic_principal_id(subject.authority.tenant.as_str(), subject.actor.id.as_str())
            .unwrap()
    );
}

#[tokio::test]
async fn same_deployment_retry_preserves_first_execution_capture() {
    let db = database().await;
    let state = HubState::new(db.a.clone());
    let input = draft();
    let (canonical, first) = state.create_task_route(input.clone()).await.unwrap();
    let mut components = capture().components().clone();
    components.insert(
        ServerSlug::parse("another-server").unwrap(),
        veoveo_hub_sdk::ResolvedComponent::Unavailable {},
    );
    let second = veoveo_hub_sdk::ResolvedComposition::new(components);
    state.hub_store().retain_composition(&second).await.unwrap();
    let mut retry = input;
    retry.execution = second.context();
    assert_ne!(retry.execution, first.execution);
    let (same, retained) = state.create_task_route(retry).await.unwrap();
    assert_eq!(same, canonical);
    assert_eq!(retained.execution, first.execution);
    assert_eq!(retained.deployment, first.deployment);
}

#[tokio::test]
async fn identical_source_tasks_from_two_deployments_never_share_a_route() {
    let db = database().await;
    let state = HubState::new(db.a.clone());
    let input = draft();
    let (first, _) = state.create_task_route(input.clone()).await.unwrap();
    let mut components = capture().components().clone();
    components.insert(
        input.server.clone(),
        veoveo_hub_sdk::ResolvedComponent::Deployment {
            deployment: deployment(4),
        },
    );
    let composition = veoveo_hub_sdk::ResolvedComposition::new(components);
    state
        .hub_store()
        .retain_composition(&composition)
        .await
        .unwrap();
    let mut replacement = input.clone();
    replacement.deployment = deployment(4);
    replacement.execution = composition.context();
    let (second, _) = state.create_task_route(replacement).await.unwrap();
    assert_ne!(first, second);
    assert_eq!(state.create_task_route(input).await.unwrap().0, first);
    assert_eq!(
        state
            .task_route(&first, &input_tenant())
            .await
            .unwrap()
            .unwrap()
            .deployment,
        deployment(1)
    );
    assert_eq!(
        state
            .task_route(&second, &input_tenant())
            .await
            .unwrap()
            .unwrap()
            .deployment,
        deployment(4)
    );
}

/// The person of [`draft`]'s route as a child Task acts for them: through
/// `another-server`, whose call created the child.
fn child_caller() -> veoveo_hub_sdk::DelegatedCaller {
    let subject = crate::mcp::task_ownership_tests::subject();
    veoveo_hub_sdk::DelegatedCaller {
        client: subject.access_token.oauth_client_id.clone(),
        actor: subject.actor.clone(),
        authority: subject.authority.clone(),
        request_context: subject.request_context().unwrap(),
        delegation_context: Some(veoveo_hub_sdk::DelegationContext {
            actors: vec![veoveo_hub_sdk::ActingServer {
                deployment: deployment(2),
                server: ServerSlug::parse("another-server").unwrap(),
                client: veoveo_types::OAuthClientId::parse("another-server-0123456789abcd")
                    .unwrap(),
            }],
            task: None,
            expires_at: Utc::now(),
        }),
    }
}

fn parent(task: &str) -> veoveo_hub_sdk::DelegatingTask {
    veoveo_hub_sdk::DelegatingTask {
        server: ServerSlug::parse("another-server").unwrap(),
        deployment: deployment(2),
        task: veoveo_hub_sdk::OpaqueTaskId::parse(task).unwrap(),
    }
}

#[tokio::test]
async fn a_child_task_acts_for_its_caller_while_its_route_lives_and_at_most_seven_days() {
    let db = database().await;
    let state = HubState::new(db.a.clone());
    let mut short = draft();
    short.delegated_caller = Some(child_caller());
    let (_, route) = state.create_task_route(short.clone()).await.unwrap();
    let delegation = state
        .task_delegation(&short.server, short.deployment, &short.source_task_id)
        .await
        .unwrap()
        .expect("a child named by no parent acts for its caller");
    let context = delegation.caller.delegation_context.unwrap();
    assert_eq!(
        context.actors,
        child_caller().delegation_context.unwrap().actors
    );
    assert_eq!(context.task, None);
    assert_eq!(context.expires_at, route.expires_at);

    let mut long = draft();
    long.source_task_id = "opaque-provider-task/long".into();
    long.ttl_ms = Some(30 * 24 * 60 * 60 * 1_000);
    long.delegated_caller = Some(child_caller());
    let before = Utc::now();
    let (_, route) = state.create_task_route(long.clone()).await.unwrap();
    let context = state
        .task_delegation(&long.server, long.deployment, &long.source_task_id)
        .await
        .unwrap()
        .unwrap()
        .caller
        .delegation_context
        .unwrap();
    assert!(context.expires_at < route.expires_at);
    assert!(context.expires_at >= before + TimeDelta::days(7));
    assert!(context.expires_at <= Utc::now() + TimeDelta::days(7));
}

#[tokio::test]
async fn a_child_names_its_parent_for_its_owner_and_keeps_no_caller_once_its_parent_ended() {
    let db = database().await;
    let state = HubState::new(db.a.clone());
    let subject = crate::mcp::task_ownership_tests::subject();
    let mut child = draft();
    child.delegated_caller = Some(child_caller());
    // No Task runs under this identifier, so the parent has ended.
    let ended = parent("019a5b30-0000-7000-8000-00000000abcd");
    child.parent = Some(ended.clone());
    let (canonical, _) = state.create_task_route(child.clone()).await.unwrap();
    assert!(
        state
            .task_delegation(&child.server, child.deployment, &child.source_task_id)
            .await
            .unwrap()
            .is_none()
    );
    let children = state
        .child_task_routes(&ended, &child.profile, &input_tenant(), &subject.actor.id)
        .await
        .unwrap();
    assert_eq!(
        children
            .iter()
            .map(|route| (&route.id, route.source_task_id.as_str()))
            .collect::<Vec<_>>(),
        [(&canonical, child.source_task_id.as_str())]
    );
    // Only the parent's own children, only of the same owner.
    let other_parent = parent("019a5b30-0000-7000-8000-00000000dcba");
    assert!(
        state
            .child_task_routes(
                &other_parent,
                &child.profile,
                &input_tenant(),
                &subject.actor.id
            )
            .await
            .unwrap()
            .is_empty()
    );
    let stranger = veoveo_types::PrincipalId::parse("https://issuer.test#stranger").unwrap();
    assert!(
        state
            .child_task_routes(&ended, &child.profile, &input_tenant(), &stranger)
            .await
            .unwrap()
            .is_empty()
    );
    // A retried projection keeps the parent the first one recorded.
    let mut retry = child.clone();
    retry.parent = Some(other_parent.clone());
    let (same, _) = state.create_task_route(retry).await.unwrap();
    assert_eq!(same, canonical);
    assert!(
        state
            .child_task_routes(
                &other_parent,
                &child.profile,
                &input_tenant(),
                &subject.actor.id
            )
            .await
            .unwrap()
            .is_empty()
    );
}
