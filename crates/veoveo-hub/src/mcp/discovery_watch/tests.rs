//! Live publication fences cache watches opened from immutable admitted views.
use super::*;
use crate::mcp::discovery::AdmittedCatalog;
use crate::{HubCatalog, HubCatalogHandle, HubState};
use rmcp::{
    ClientLifecycleMode, ClientServiceExt, ServerHandler, ServiceExt,
    model::{ProtocolVersion, ServerCapabilities, ServerConfig, Tool},
    service::{RoleClient, RunningService, SubscriptionContext},
    transport::streamable_http_server::StreamableHttpService,
};
use tokio::sync::mpsc;
use veoveo_hub_sdk::{ResolvedComponent, ResolvedComposition, hub::HubDiscoverySurface as Surface};

const DEADLINE: Duration = Duration::from_secs(3);

#[derive(Clone)]
struct Source {
    opened: mpsc::UnboundedSender<()>,
    ended: mpsc::UnboundedSender<()>,
    infos: mpsc::UnboundedSender<()>,
    changes: tokio::sync::broadcast::Sender<Surface>,
    list_changed: bool,
    full_surfaces: bool,
}
struct Ended(mpsc::UnboundedSender<()>);
impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}
impl ServerHandler for Source {
    fn get_info(&self) -> ServerConfig {
        let _ = self.infos.send(());
        let mut capabilities = if self.full_surfaces {
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_resources_list_changed()
                .enable_prompts()
                .enable_prompts_list_changed()
                .build()
        } else {
            ServerCapabilities::builder().enable_tools().build()
        };
        if self.list_changed {
            capabilities.tools.as_mut().unwrap().list_changed = Some(true);
        }
        ServerConfig::new(capabilities)
    }
    fn accepted_subscription_filter(
        &self,
        requested: &SubscriptionFilter,
    ) -> Option<SubscriptionFilter> {
        Some(requested.clone())
    }
    async fn listen(&self, context: SubscriptionContext) -> Result<(), McpError> {
        // Observe both normal cancellation and disposal of this actual listen future.
        let _ended = Ended(self.ended.clone());
        let mut changes = self.changes.subscribe();
        self.opened.send(()).unwrap();
        loop {
            tokio::select! {
                () = context.cancelled() => return Ok(()),
                changed = changes.recv() => {
                    match changed.expect("fixture change channel closed or lagged") {
                        Surface::Tools => context.sink().notify_tool_list_changed().await,
                        Surface::Resources | Surface::ResourceTemplates => context.sink().notify_resource_list_changed().await,
                        Surface::Prompts => context.sink().notify_prompt_list_changed().await,
                        Surface::Skills => unreachable!("no independent skill change notification"),
                    }.map_err(|_| mcp_internal("fixture notification failed"))?;
                }
            }
        }
    }
}

#[derive(Clone)]
struct Downstream;
impl ServerHandler for Downstream {
    // rmcp answers `tools/list` only for a server that advertises tools.
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

struct Fixture {
    root: HubMcp,
    server: crate::registration::RegisteredServer,
    opened: mpsc::UnboundedReceiver<()>,
    ended: mpsc::UnboundedReceiver<()>,
    infos: mpsc::UnboundedReceiver<()>,
    changes: tokio::sync::broadcast::Sender<Surface>,
    downstream: RunningService<RoleServer, Downstream>,
    _client: RunningService<RoleClient, ()>,
    serving: tokio::task::JoinHandle<()>,
    _database: crate::test_store::TestDb,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.serving.abort();
    }
}
impl Fixture {
    async fn new() -> Self {
        Self::with_surfaces(false).await
    }
    async fn with_surfaces(full_surfaces: bool) -> Self {
        let _ = veoveo_hub_sdk::tls::install();
        let database = crate::test_store::TestDb::new().await;
        let (opened, receiver) = mpsc::unbounded_channel();
        let (ended, ended_receiver) = mpsc::unbounded_channel();
        let (infos, info_receiver) = mpsc::unbounded_channel();
        let (changes, _) = tokio::sync::broadcast::channel(8);
        let source = Source {
            opened,
            ended,
            infos,
            changes: changes.clone(),
            list_changed: true,
            full_surfaces,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/mcp", listener.local_addr().unwrap());
        let service = StreamableHttpService::new(
            move || Ok(source.clone()),
            veoveo_hub_sdk::stateless_session_manager(),
            veoveo_hub_sdk::canonical_streamable_http_server_config(),
        );
        let router = axum::Router::new().nest_service("/mcp", service);
        let serving = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let mut server = crate::test_catalog::registered_server("watch-fixture", &endpoint);
        let mut declaration = (*server.authorization).clone();
        declaration.requirements.tools.insert(
            "sample".parse().unwrap(),
            veoveo_hub_sdk::registration::RouteAccess::Authenticated,
        );
        if full_surfaces {
            use veoveo_hub_sdk::registration::RouteAccess;
            declaration.requirements.resources.insert(
                veoveo_types::ResourceUri::new("watch-fixture://sample").unwrap(),
                RouteAccess::Authenticated,
            );
            declaration.requirements.resource_templates.insert(
                veoveo_types::ResourceTemplateUri::new("watch-fixture://sample/{id}").unwrap(),
                RouteAccess::Authenticated,
            );
            declaration
                .requirements
                .prompts
                .insert("sample".parse().unwrap(), RouteAccess::Authenticated);
        }
        server.authorization = Arc::new(declaration);
        server.capabilities =
            crate::registration::ServerCapabilities::from_declaration(&server.authorization);
        let plane = serde_json::from_str(include_str!("../../../testdata/hub.json")).unwrap();
        let catalog = HubCatalog::from_control_plane(plane, crate::test_catalog::binding())
            .unwrap()
            .with_registrations(crate::registration::RegistrationSnapshot::new([
                server.clone()
            ]));
        let root = HubMcp::new(
            HubCatalogHandle::new(Arc::new(catalog)),
            "workspace".parse().unwrap(),
            HubState::new(database.a.clone()),
            crate::test_catalog::token_issuer(),
            crate::mcp::upstream_http::HubUpstreamHttpClientPool::new(),
        );
        let (server_io, client_io) = tokio::io::duplex(8192);
        let downstream = tokio::spawn(async move { Downstream.serve(server_io).await.unwrap() });
        let client = ()
            .serve_with_lifecycle(
                client_io,
                ClientLifecycleMode::Discover {
                    preferred_versions: vec![ProtocolVersion::V_2026_07_28],
                },
            )
            .await
            .unwrap();
        // `server/discover` alone selects no lifecycle: the downstream session starts
        // with the client's first request that carries its own metadata.
        let (downstream, listed) = tokio::join!(downstream, client.list_tools(None));
        let downstream = downstream.unwrap();
        listed.unwrap();
        Self {
            root,
            server,
            opened: receiver,
            ended: ended_receiver,
            infos: info_receiver,
            changes,
            downstream,
            _client: client,
            serving,
            _database: database,
        }
    }

    fn admitted(&self) -> (HubMcp, AuthenticatedSubject, DiscoveryCacheKey) {
        self.admitted_with(&[])
    }

    fn admitted_with(
        &self,
        others: &[crate::registration::RegisteredServer],
    ) -> (HubMcp, AuthenticatedSubject, DiscoveryCacheKey) {
        let snapshot = self.root.live_catalog.snapshot();
        let composition = ResolvedComposition::new(
            std::iter::once(&self.server)
                .chain(others)
                .map(|server| {
                    (
                        server.slug.clone(),
                        ResolvedComponent::Deployment {
                            deployment: server.deployment,
                        },
                    )
                })
                .collect(),
        );
        let mut subject = crate::mcp::task_ownership_tests::subject();
        subject.execution = Some(composition.context());
        let view = self.root.for_admission(
            &snapshot,
            crate::execution::Admitted {
                composition,
                unavailable: BTreeMap::new(),
            },
            subject.access_token.oauth_client_id.clone(),
        );
        let key = DiscoveryCacheKey {
            catalog_generation: snapshot.generation(),
            principal: subject.actor.id.clone(),
            authorization_fingerprint: crate::mcp::discovery_authorization_fingerprint(&subject)
                .unwrap(),
            server: self.server.slug.clone(),
            link: None,
        };
        (view, subject, key)
    }

    async fn open(
        &mut self,
        view: &HubMcp,
        subject: &AuthenticatedSubject,
        key: &DiscoveryCacheKey,
    ) -> CancellationToken {
        tokio::time::timeout(
            DEADLINE,
            view.ensure_discovery_watch(key, self.downstream.peer().clone(), subject),
        )
        .await
        .unwrap()
        .unwrap();
        tokio::time::timeout(DEADLINE, self.opened.recv())
            .await
            .unwrap()
            .unwrap();
        let cell = view
            .discovery_watches
            .watches
            .lock()
            .await
            .get(key)
            .unwrap()
            .clone();
        let cancelled = cell.get().unwrap().cancelled.clone();
        // Healthy reuse exercises the actual ensure method, not just a map lookup.
        view.ensure_discovery_watch(key, self.downstream.peer().clone(), subject)
            .await
            .unwrap();
        let reused = view
            .discovery_watches
            .watches
            .lock()
            .await
            .get(key)
            .unwrap()
            .clone();
        assert!(Arc::ptr_eq(&cell, &reused));
        assert!(!cancelled.is_cancelled());
        assert!(view.discovery_watch_active(key).await);
        assert!(matches!(
            self.opened.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        cancelled
    }

    fn publish(&self) {
        self.root.live_catalog.replace_registrations(
            crate::registration::RegistrationSnapshot::new([self.server.clone()]),
        );
    }
}

fn payload(description: &'static str, denied: u32) -> AdmittedCatalog<Tool> {
    AdmittedCatalog {
        items: vec![Tool::new("sample", description, Arc::default())],
        denied,
    }
}

/// A view's call is admitted from its one server's discovered list, as that server
/// declares its tools to this person. Any other caller names no App.
#[tokio::test]
async fn a_views_call_is_admitted_from_its_servers_discovered_list() {
    use veoveo_hub_sdk::apps::{UiVisibility, link_tool_to_app};
    let mut fixture = Fixture::new().await;
    let (view, subject, key) = fixture.admitted();
    // A list held before its server's change stream opened is not trusted, so the stream first.
    fixture.open(&view, &subject, &key).await;
    let app = crate::apps::AppView::from_path("/apps/watch-fixture/board.html").unwrap();
    let tool = |name: &str| Tool::new(name.to_owned(), "fixture tool", Arc::default());
    let items = vec![
        link_tool_to_app(tool("watch-fixture__move"), app.uri(), &[UiVisibility::App]),
        link_tool_to_app(
            tool("watch-fixture__summarize"),
            app.uri(),
            &[UiVisibility::Model],
        ),
        link_tool_to_app(
            tool("watch-fixture__other"),
            "ui://watch-fixture/other.html",
            &[UiVisibility::App],
        ),
        tool("watch-fixture__unlinked"),
    ];
    cache(&view, &key, &AdmittedCatalog { items, denied: 0 }).await;
    let context = |caller: Option<crate::apps::AppCaller>| {
        let mut context = rmcp::service::RequestContext::new(
            rmcp::model::NumberOrString::Number(1),
            fixture.downstream.peer().clone(),
        );
        let (mut parts, ()) = axum::http::Request::new(()).into_parts();
        if let Some(caller) = caller {
            parts.extensions.insert(caller);
        }
        context.extensions.insert(parts);
        context
    };
    let caller = crate::apps::AppCaller::new(&app);
    view.admit_app_caller(
        &fixture.server,
        "watch-fixture__move",
        &context(Some(caller.clone())),
        &subject,
    )
    .await
    .unwrap();
    for target in [
        "watch-fixture__summarize",
        "watch-fixture__other",
        "watch-fixture__unlinked",
        "watch-fixture__absent",
        "watch-fixture__watch-fixture__move",
    ] {
        let refused = view
            .admit_app_caller(
                &fixture.server,
                target,
                &context(Some(caller.clone())),
                &subject,
            )
            .await
            .unwrap_err();
        assert_eq!(
            refused.code,
            rmcp::model::ErrorCode::INVALID_PARAMS,
            "{target}"
        );
        assert!(
            refused.message.contains("is not linked to the App"),
            "{target}"
        );
    }
    view.admit_app_caller(
        &fixture.server,
        "watch-fixture__unlinked",
        &context(None),
        &subject,
    )
    .await
    .unwrap();
}

async fn cache(view: &HubMcp, key: &DiscoveryCacheKey, value: &AdmittedCatalog<Tool>) {
    let fetch = view.discovery.start_tools(key.clone()).await.unwrap();
    view.discovery
        .finish_tools(fetch.with_denied(value.denied), value.items.clone())
        .await;
    assert_eq!(view.discovery.tools(key).await, Some(value.clone()));
}

#[tokio::test]
async fn a_warm_list_withdrawn_during_another_providers_fetch_cannot_reappear() {
    let mut fixture = Fixture::new().await;
    let mut peer = crate::test_catalog::registered_server("peer", "https://peer.example/mcp");
    peer.authorization = fixture.server.authorization.clone();
    peer.capabilities = fixture.server.capabilities;
    fixture.root.live_catalog.replace_registrations(
        crate::registration::RegistrationSnapshot::new([fixture.server.clone(), peer.clone()]),
    );
    let (view, subject, key) = fixture.admitted_with(std::slice::from_ref(&peer));
    let peer_key = DiscoveryCacheKey {
        server: peer.slug,
        ..key.clone()
    };
    fixture.open(&view, &subject, &key).await;
    view.discovery_watches
        .learned_unchanging(key.catalog_generation, peer.deployment);
    cache(&view, &key, &payload("withdrawn", 7)).await;
    let held = view
        .discovery
        .begin(Surface::Tools, peer_key)
        .await
        .unwrap();
    let list = || {
        view.available_tools(
            rmcp::service::RequestContext::new(
                rmcp::model::NumberOrString::Number(1),
                fixture.downstream.peer().clone(),
            ),
            subject.clone(),
        )
    };
    let mut pending = std::pin::pin!(list());
    assert!(futures::poll!(&mut pending).is_pending());
    view.discovery.invalidate_tools(&key.server).await;
    view.discovery
        .finish_tools(held.with_denied(2), payload("healthy", 2).items)
        .await;
    let (tools, gaps, denied) = pending.await.unwrap();
    assert_eq!(tools, payload("healthy", 2).items);
    assert_eq!(denied, 2);
    assert_eq!(gaps.failures.len(), 1);
    assert_eq!(gaps.failures[0].server, key.server);

    cache(&view, &key, &payload("replacement", 3)).await;
    let (tools, gaps, denied) = list().await.unwrap();
    assert!(gaps.is_empty());
    assert_eq!(denied, 5);
    assert_eq!(tools.len(), 2);
    assert!(
        tools
            .iter()
            .any(|t| t.description.as_deref() == Some("replacement"))
    );
}

#[tokio::test]
async fn discovery_must_still_be_current_after_its_audit_wait() {
    use veoveo_hub_sdk::audit::DiscoveryKind;
    let fixture = Fixture::new().await;
    let mut subject = crate::mcp::task_ownership_tests::subject();
    subject.execution = None;
    let snapshot = fixture.root.live_catalog.snapshot();
    let direct = fixture
        .root
        .admit_request(&snapshot, &mut subject)
        .await
        .unwrap();
    let captured = fixture
        .root
        .admit_request(&snapshot, &mut subject)
        .await
        .unwrap();
    let other = veoveo_types::PrincipalId::parse("another-reader").unwrap();
    let signal = &fixture.root.state.selection_changes;
    let independent = direct.record_discovery(&subject, DiscoveryKind::Tools, vec![], 0);
    tokio::pin!(independent);
    assert!(futures::poll!(&mut independent).is_pending());
    let _ = signal.send(other.clone());
    independent.await.unwrap();

    let stale = direct.record_discovery(&subject, DiscoveryKind::Resources, vec![], 0);
    tokio::pin!(stale);
    assert!(futures::poll!(&mut stale).is_pending());
    let _ = signal.send(subject.principal.id.clone());
    let obsolete = "catalog selection changed; retry discovery";
    assert_eq!(
        stale
            .await
            .expect_err("a switched principal received the old list")
            .message,
        obsolete
    );
    captured
        .record_discovery(&subject, DiscoveryKind::Resources, vec![], 0)
        .await
        .unwrap();

    let mut current = subject.clone();
    current.execution = None;
    let fresh = fixture
        .root
        .admit_request(&snapshot, &mut current)
        .await
        .unwrap();
    fresh
        .record_discovery(&current, DiscoveryKind::Skills, vec![], 0)
        .await
        .unwrap();
    for _ in 0..512 {
        let _ = signal.send(other.clone());
    }
    assert_eq!(
        fresh
            .record_discovery(&current, DiscoveryKind::Skills, vec![], 0)
            .await
            .expect_err("lost notices require a new request")
            .message,
        obsolete
    );
    fixture.publish();
    assert_eq!(
        captured
            .record_discovery(&subject, DiscoveryKind::Prompts, vec![], 0)
            .await
            .expect_err("a publication superseded the previous generation")
            .message,
        obsolete
    );
}

#[tokio::test]
async fn live_publication_fences_a_selected_discovery_watch() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut fixture = Fixture::new().await;
        let (view, subject, key) = fixture.admitted();
        let cancelled = fixture.open(&view, &subject, &key).await;
        cache(&view, &key, &payload("before publication", 7)).await;
        let late = view
            .discovery
            .start_tools(key.clone())
            .await
            .unwrap()
            .with_denied(11);
        fixture.publish();
        // Collect every observation even when the pre-fix cancellation wait expires.
        let ended = tokio::time::timeout(DEADLINE, cancelled.cancelled())
            .await
            .is_ok();
        let upstream_ended = tokio::time::timeout(DEADLINE, fixture.ended.recv())
            .await
            .ok()
            .flatten()
            .is_some();
        let active = view.discovery_watch_active(&key).await;
        let after_publication = view.discovery.tools(&key).await;
        view.discovery
            .finish_tools(late, payload("late old response", 11).items)
            .await;
        let after_late = view.discovery.tools(&key).await;
        assert_eq!(
            (ended, upstream_ended, active, after_publication, after_late),
            (true, true, false, None, None)
        );
    })
    .await
    .expect("selected watch publication scenario exceeded its bound");
}

#[tokio::test]
async fn stale_admission_cannot_remove_a_newer_discovery_watch() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut fixture = Fixture::new().await;
        let (old, subject, old_key) = fixture.admitted();
        fixture.publish();
        let (current, current_subject, key) = fixture.admitted();
        let cancelled = fixture.open(&current, &current_subject, &key).await;
        let expected = payload("current complete descriptor", 13);
        cache(&current, &key, &expected).await;
        let result = old
            .ensure_discovery_watch(&old_key, fixture.downstream.peer().clone(), &subject)
            .await;
        let refused = result.err().map(|error| error.message.to_string());
        let retained = current
            .discovery_watches
            .watches
            .lock()
            .await
            .contains_key(&key);
        let active = !cancelled.is_cancelled();
        let contents = current.discovery.tools(&key).await;
        assert_eq!(
            (refused, retained, active, contents),
            (
                Some("catalog changed during discovery; retry".to_owned()),
                true,
                true,
                Some(expected)
            ),
        );
    })
    .await
    .expect("stale admission/new watch scenario exceeded its bound");
}

#[tokio::test]
async fn publication_while_ensure_waits_for_watch_lock_is_rechecked() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut fixture = Fixture::new().await;
        let (view, subject, key) = fixture.admitted();
        let cancelled = fixture.open(&view, &subject, &key).await;
        let guard = view.discovery_watches.watches.lock().await;
        let pending =
            view.ensure_discovery_watch(&key, fixture.downstream.peer().clone(), &subject);
        tokio::pin!(pending);
        // The first await in ensure is this held mutex: no sleep or test hook.
        assert!(futures::poll!(pending.as_mut()).is_pending());
        fixture.publish();
        drop(guard);
        let result = pending.await;
        let refused = result.err().map(|error| error.message.to_string());
        let ended = tokio::time::timeout(DEADLINE, cancelled.cancelled())
            .await
            .is_ok();
        let active = view.discovery_watch_active(&key).await;
        assert_eq!(
            (refused, ended, active),
            (
                Some("catalog changed during discovery; retry".to_owned()),
                true,
                false
            )
        );
    })
    .await
    .expect("watch-lock publication scenario exceeded its bound");
}

/// Real catalog contribution: the caller holds a read grant on the runners' source.
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
struct RunnerGrantFixture {
    tenant: String,
    principal: String,
    repository: String,
}
impl crate::contract::CatalogSection for RunnerGrantFixture {
    fn validate(
        &self,
        facts: &crate::contract::CatalogFacts,
    ) -> Result<(), veoveo_types::ExtensionError> {
        if !facts
            .tenants
            .contains(&veoveo_types::TenantId::parse(&self.tenant).unwrap())
        {
            return Err(veoveo_types::ExtensionError::new("unknown fixture tenant"));
        }
        Ok(())
    }

    fn protected_resources(&self) -> Vec<crate::contract::ProtectedResourceDescriptor> {
        Vec::new()
    }

    fn repository_grants(
        &self,
    ) -> Result<Vec<crate::contract::RepositoryGrantDescriptor>, veoveo_types::ExtensionError> {
        Ok(vec![crate::contract::RepositoryGrantDescriptor {
            tenant: veoveo_types::TenantId::parse(&self.tenant).unwrap(),
            repository: veoveo_hub_sdk::registration::RepositoryId::parse(&self.repository)
                .unwrap(),
            grantee: crate::contract::RepositoryGrantee::Principal(
                veoveo_types::PrincipalId::parse(&self.principal).unwrap(),
            ),
            actions: BTreeSet::new(),
        }])
    }
}

/// Observe the same production path for either two links of one selection, or two
/// selections of one link. Only the initialized endpoint's capability differs.
async fn unchanging_runner_isolation(same_link: bool) {
    let mut fixture = Fixture::new().await;
    let (opened, mut static_opened) = mpsc::unbounded_channel();
    let (ended, _) = mpsc::unbounded_channel();
    let (infos, mut static_infos) = mpsc::unbounded_channel();
    let static_source = Source {
        opened,
        ended,
        infos,
        changes: tokio::sync::broadcast::channel(8).0,
        list_changed: false,
        full_surfaces: false,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/mcp", listener.local_addr().unwrap());
    let service = StreamableHttpService::new(
        move || Ok(static_source.clone()),
        veoveo_hub_sdk::stateless_session_manager(),
        veoveo_hub_sdk::canonical_streamable_http_server_config(),
    );
    let router = axum::Router::new().nest_service("/mcp", service);
    let static_serving = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let repository = veoveo_hub_sdk::registration::RepositoryId::parse("a".repeat(32)).unwrap();
    let mut static_server = fixture.server.clone();
    static_server.deployment = veoveo_hub_sdk::DeploymentId::new();
    static_server.endpoint =
        veoveo_hub_sdk::registration::ServerEndpoint::new(endpoint.parse().unwrap()).unwrap();
    static_server.branch = Some("static".parse().unwrap());
    static_server.runner = Some(crate::registration::RunnerOf {
        link: "first".parse().unwrap(),
        repository: repository.clone(),
    });
    fixture.server.branch = Some(
        if same_link { "dynamic" } else { "static" }
            .parse()
            .unwrap(),
    );
    fixture.server.runner = Some(crate::registration::RunnerOf {
        link: if same_link { "first" } else { "second" }.parse().unwrap(),
        repository: repository.clone(),
    });
    assert_eq!(static_server.authorization, fixture.server.authorization);

    let mut plane: crate::control_plane::HubControlPlane =
        serde_json::from_str(include_str!("../../../testdata/hub.json")).unwrap();
    let tenant = plane.tenants[0].id.clone();
    let policy_revision = plane.profiles[0].policy_version.clone();
    let mut subject = crate::mcp::task_ownership_tests::subject();
    // This fixture admits the configured tenant, not the Task fixture's enterprise.
    subject.actor.tenant = Some(tenant.clone());
    subject.principal.tenant = Some(tenant.clone());
    subject.authority.tenant = tenant;
    subject.authority.policy_revision = policy_revision;
    let grant = RunnerGrantFixture {
        tenant: subject.principal.tenant.as_ref().unwrap().to_string(),
        principal: subject.principal.id.to_string(),
        repository: repository.to_string(),
    };
    let mut builder = crate::kernel_catalog_registry_builder().unwrap();
    builder
        .register_section::<RunnerGrantFixture>("watchfixture".parse().unwrap())
        .unwrap();
    let binding = crate::HubCatalogAdmission::unbound()
        .bind(builder.build().unwrap())
        .unwrap();
    plane.extensions.insert(
        "watchfixture".to_owned(),
        serde_json::to_value(grant).unwrap(),
    );
    let catalog = HubCatalog::from_control_plane(plane, binding)
        .unwrap()
        .with_registrations(crate::registration::RegistrationSnapshot::new([
            static_server.clone(),
            fixture.server.clone(),
        ]));
    // The grant is admitted through the same contribution that production uses.
    for server in [&static_server, &fixture.server] {
        assert!(catalog.reaches(&subject.principal, server));
        assert_eq!(
            catalog
                .repository_grant(&subject.principal, &repository)
                .unwrap()
                .repository,
            repository,
        );
    }
    fixture.root = HubMcp::new(
        HubCatalogHandle::new(Arc::new(catalog)),
        "workspace".parse().unwrap(),
        HubState::new(fixture._database.a.clone()),
        crate::test_catalog::token_issuer(),
        crate::mcp::upstream_http::HubUpstreamHttpClientPool::new(),
    );
    let snapshot = fixture.root.live_catalog.snapshot();
    let admitted = |server: &crate::registration::RegisteredServer| {
        let runners = if same_link {
            BTreeMap::from([(server.link().unwrap().clone(), server.deployment)])
        } else {
            BTreeMap::from([
                (
                    static_server.link().unwrap().clone(),
                    static_server.deployment,
                ),
                (
                    fixture.server.link().unwrap().clone(),
                    fixture.server.deployment,
                ),
            ])
        };
        let composition = ResolvedComposition::new(BTreeMap::from([(
            server.slug.clone(),
            ResolvedComponent::Runners { runners },
        )]));
        let mut subject = subject.clone();
        subject.execution = Some(composition.context());
        let view = fixture.root.for_admission(
            &snapshot,
            crate::execution::Admitted {
                composition,
                unavailable: BTreeMap::new(),
            },
            subject.access_token.oauth_client_id.clone(),
        );
        let selected = view.catalog.current();
        assert_eq!(
            selected
                .keyed_server(&view.profile_id, &server.slug, server.link())
                .unwrap()
                .deployment,
            server.deployment,
        );
        let key = DiscoveryCacheKey {
            catalog_generation: snapshot.generation(),
            principal: subject.actor.id.clone(),
            authorization_fingerprint: crate::mcp::discovery_authorization_fingerprint(&subject)
                .unwrap(),
            server: server.slug.clone(),
            link: server.link().cloned(),
        };
        (view, subject, key)
    };
    let (static_view, static_subject, static_key) = admitted(&static_server);
    let (dynamic_view, dynamic_subject, dynamic_key) = admitted(&fixture.server);
    assert_ne!(static_key, dynamic_key);
    assert_eq!(
        static_key.catalog_generation,
        dynamic_key.catalog_generation
    );
    assert_eq!(static_key.link == dynamic_key.link, same_link);
    assert_eq!(
        static_key.authorization_fingerprint == dynamic_key.authorization_fingerprint,
        !same_link,
    );

    static_view
        .ensure_discovery_watch(
            &static_key,
            fixture.downstream.peer().clone(),
            &static_subject,
        )
        .await
        .unwrap();
    assert!(
        static_infos.try_recv().is_ok(),
        "static runner was actually discovered"
    );
    while static_infos.try_recv().is_ok() {}
    static_view
        .ensure_discovery_watch(
            &static_key,
            fixture.downstream.peer().clone(),
            &static_subject,
        )
        .await
        .unwrap();
    let static_reused = matches!(
        static_infos.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );
    let static_not_watched = matches!(
        static_opened.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );

    // Record the pre-ensure result instead of aborting before the other observations.
    let active_before = dynamic_view.discovery_watch_active(&dynamic_key).await;
    dynamic_view
        .ensure_discovery_watch(
            &dynamic_key,
            fixture.downstream.peer().clone(),
            &dynamic_subject,
        )
        .await
        .unwrap();
    let opened = tokio::time::timeout(DEADLINE, fixture.opened.recv())
        .await
        .ok()
        .flatten()
        .is_some();
    let discovered = fixture.infos.try_recv().is_ok();
    while fixture.infos.try_recv().is_ok() {}
    let first_cell = dynamic_view
        .discovery_watches
        .watches
        .lock()
        .await
        .get(&dynamic_key)
        .cloned();
    dynamic_view
        .ensure_discovery_watch(
            &dynamic_key,
            fixture.downstream.peer().clone(),
            &dynamic_subject,
        )
        .await
        .unwrap();
    let next_cell = dynamic_view
        .discovery_watches
        .watches
        .lock()
        .await
        .get(&dynamic_key)
        .cloned();
    let reused = match (first_cell, next_cell) {
        (Some(first), Some(next)) => Arc::ptr_eq(&first, &next),
        _ => false,
    };
    let no_extra_discovery = matches!(
        fixture.infos.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );
    let no_extra_listen = matches!(
        fixture.opened.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    );
    let expected = payload("dynamic runner complete descriptor", 17);
    cache(&dynamic_view, &dynamic_key, &expected).await;
    let notified = fixture.changes.send(Surface::Tools).is_ok();
    let evicted = tokio::time::timeout(DEADLINE, async {
        loop {
            if dynamic_view.discovery.tools(&dynamic_key).await.is_none() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .is_ok();
    let contents = dynamic_view.discovery.tools(&dynamic_key).await;
    static_serving.abort();
    assert_eq!(
        (
            static_reused,
            static_not_watched,
            active_before,
            opened,
            discovered,
            reused,
            no_extra_discovery,
            no_extra_listen,
            notified,
            evicted,
            contents
        ),
        (
            true, true, false, true, true, true, true, true, true, true, None
        ),
    );
}

#[tokio::test]
async fn an_unchanging_link_does_not_suppress_another_runners_watch() {
    tokio::time::timeout(Duration::from_secs(30), unchanging_runner_isolation(false))
        .await
        .expect("different-link watch isolation exceeded its bound");
}

#[tokio::test]
async fn an_unchanging_deployment_does_not_suppress_the_same_link_in_another_selection() {
    tokio::time::timeout(Duration::from_secs(30), unchanging_runner_isolation(true))
        .await
        .expect("selected-deployment watch isolation exceeded its bound");
}

#[tokio::test]
async fn browser_catalog_scope_uses_current_admitted_selection_and_fences_publication() {
    use crate::mcp::catalog_view::{Capture, CatalogRequest, ReadState, Target};
    let fixture = Fixture::new().await;
    let (view, subject, key) = fixture.admitted();
    let context = |scope: Option<CatalogRequest>| {
        let mut context = rmcp::service::RequestContext::new(
            rmcp::model::NumberOrString::Number(1),
            fixture.downstream.peer().clone(),
        );
        let (mut parts, ()) = axum::http::Request::new(()).into_parts();
        if let Some(scope) = scope {
            parts.extensions.insert(scope);
        }
        context.extensions.insert(parts);
        context
    };
    let capture = Capture::default();
    view.capture_catalog_plan(
        &context(Some(CatalogRequest::Plan(capture.clone()))),
        &subject,
    )
    .unwrap();
    let mut plan = capture.take().unwrap();
    let job = plan
        .jobs
        .iter()
        .find(|job| job.surface == Surface::Tools)
        .unwrap()
        .clone();
    assert_eq!(
        job.target,
        Target::Provider {
            server: fixture.server.slug.clone(),
            link: None
        }
    );
    let selected = context(Some(CatalogRequest::List {
        epoch: plan.epoch.clone(),
        job: job.clone(),
        state: ReadState::default(),
    }));
    assert_eq!(
        view.catalog_servers(&selected, &subject, Surface::Tools, |capabilities| {
            capabilities.tools
        })
        .unwrap()
        .len(),
        1
    );
    assert!(
        view.catalog_servers(&selected, &subject, Surface::Prompts, |_| true)
            .is_err()
    );
    assert_eq!(
        view.catalog_servers(&context(None), &subject, Surface::Tools, |capabilities| {
            capabilities.tools
        })
        .unwrap()
        .len(),
        1
    );
    view.discovery
        .catalog_watch_changed(&key, crate::mcp::catalog_view::ProviderChange::Lost);
    assert!(plan.invalidated(&[&job]));
    fixture.publish();
    assert!(
        view.catalog_target(&selected, &subject, Surface::Tools)
            .is_err()
    );
    let (current, refreshed, _) = fixture.admitted();
    assert!(
        current
            .catalog_target(&selected, &refreshed, Surface::Tools)
            .is_err()
    );
}

#[tokio::test]
async fn resource_and_prompt_changes_invalidate_their_own_surfaces_and_live_catalog() {
    use crate::mcp::catalog_view::Invalidation;
    use rmcp::model::{Prompt, Resource, ResourceTemplate};
    let mut fixture = Fixture::with_surfaces(true).await;
    let (view, subject, key) = fixture.admitted();
    let _watch = fixture.open(&view, &subject, &key).await;
    cache(&view, &key, &payload("current tool", 0)).await;
    let resources = view
        .discovery
        .begin(Surface::Resources, key.clone())
        .await
        .unwrap();
    view.discovery
        .finish_resources(
            resources,
            vec![Resource::new("watch-fixture://sample", "sample")],
        )
        .await;
    let templates = view
        .discovery
        .begin(Surface::ResourceTemplates, key.clone())
        .await
        .unwrap();
    view.discovery
        .finish_resource_templates(
            templates,
            vec![ResourceTemplate::new(
                "watch-fixture://sample/{id}",
                "sample",
            )],
        )
        .await;
    let prompts = view.discovery.start_prompts(key.clone()).await;
    view.discovery
        .store_prompts(
            prompts,
            vec![Prompt::new("sample", None::<String>, None)],
            0,
        )
        .await;
    let mut notices = view.discovery.subscribe_catalog_invalidations();
    fixture.changes.send(Surface::Resources).unwrap();
    for expected in [Surface::Resources, Surface::ResourceTemplates] {
        let notice = tokio::time::timeout(DEADLINE, notices.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(notice, Invalidation::Server {server, surface} if server == fixture.server.slug && surface == expected)
        );
        assert!(!view.discovery.contains(expected, &key).await);
    }
    assert!(view.discovery.contains(Surface::Tools, &key).await);
    assert!(view.discovery.contains(Surface::Prompts, &key).await);
    fixture.changes.send(Surface::Prompts).unwrap();
    let notice = tokio::time::timeout(DEADLINE, notices.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        notice,
        Invalidation::Server {
            surface: Surface::Prompts,
            ..
        }
    ));
    assert!(!view.discovery.contains(Surface::Prompts, &key).await);
    assert!(view.discovery.contains(Surface::Tools, &key).await);
}

#[tokio::test]
async fn provisional_watch_failure_is_coalesced_and_retries_without_displacing_a_newer_key() {
    let fixture = Fixture::new().await;
    let (view, _, key) = fixture.admitted();
    let watches = &view.discovery_watches;
    assert!(watches.begin_provisional(&key).await);
    assert!(!watches.begin_provisional(&key).await);
    watches.finish_provisional(&key, false).await;
    assert!(
        !watches.begin_provisional(&key).await,
        "failed opening has a cooldown"
    );
    watches
        .provisional
        .lock()
        .await
        .insert(key.clone(), Some(tokio::time::Instant::now()));
    assert!(
        watches.begin_provisional(&key).await,
        "bounded cooldown permits a retry"
    );
    let mut newer = key.clone();
    newer.catalog_generation += 1;
    assert!(watches.begin_provisional(&newer).await);
    assert!(!watches.begin_provisional(&key).await);
    watches.finish_provisional(&key, false).await;
    assert!(!watches.begin_provisional(&newer).await);
    watches.finish_provisional(&newer, true).await;
    assert!(watches.provisional.lock().await.is_empty());
}
