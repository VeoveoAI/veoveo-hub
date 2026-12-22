use super::http_response::RequestError;
use crate::contract::HubAction;
use std::{borrow::Cow, collections::BTreeMap, time::Instant};
use veoveo_audit_contract::AuditOutcome;
use veoveo_hub_sdk::HubDiscoveryMetadata;
use veoveo_hub_sdk::audit::{ToolCompletion, ToolResultKind};
use veoveo_hub_sdk::hub::HubDiscovery;
use veoveo_hub_sdk::hub::{HubDiscoveryFailure, HubDiscoverySurface};

use crate::control_plane::DiscoveryFailureMode;
use crate::observability::reported_session;
use futures::{StreamExt, stream};
use rmcp::{
    model::{
        CallToolRequest, CallToolRequestParams, CallToolResponse, CallToolResult, ClientRequest,
        CreateTaskResult, DetailedTask, ErrorData as McpError, ListToolsResult,
        PaginatedRequestParams, ServerResult, TaskPayload,
    },
    service::{Peer, PeerRequestOptions, RequestContext, RoleClient, RoleServer},
};
use serde_json::Value;
use veoveo_hub_sdk::{
    LocalToolName, RELATED_TASK_META_KEY, related_task_meta, sanitized_request_meta,
    set_related_task_meta,
};

use crate::{
    AuthenticatedSubject,
    mcp_support::{
        mcp_internal, mcp_invalid_params, parse_hub_tool, project_call_tool_resource_uris,
        project_semantic_result, project_tool_resource_metadata, semantic_result,
        unexpected_upstream_response,
    },
    state::{HubTaskRouteDraft, TaskAttribution},
};

use super::{
    HubMcp,
    discovery::{
        AdmittedCatalog, DiscoveryCacheKey, MAX_CONCURRENT_DISCOVERY, enforce_complete_discovery,
        isolate_discovery_failures,
    },
    invocation_authorization_fingerprint,
};

impl HubMcp {
    pub(super) async fn handle_list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let subject = self.authenticated(&context)?;
        let snapshot = self.catalog.snapshot();
        let catalog = snapshot.catalog().clone();
        let catalog_generation = snapshot.generation();
        let discovery_failure_mode = catalog
            .profile(&self.profile_id)
            .map(|profile| profile.discovery_failure_mode)
            .unwrap_or(DiscoveryFailureMode::FailClosed);
        let authorization_fingerprint = super::discovery_authorization_fingerprint(&subject)?;
        if discovery_failure_mode == DiscoveryFailureMode::Isolate {
            let (tools, degradation, denied) =
                self.available_tools(context, subject.clone()).await?;
            self.record_discovery(
                &subject,
                veoveo_hub_sdk::audit::DiscoveryKind::Tools,
                tools.iter().map(|tool| tool.name.to_string()).collect(),
                denied,
            )
            .await?;
            let page = super::catalog_pages::page(
                tools,
                request.as_ref(),
                super::execution_composition(&subject)?,
            )?;
            return Ok(ListToolsResult {
                tools: page.items,
                next_cursor: page.next_cursor,
                result_type: Some(rmcp::model::ResultType::COMPLETE),
                ttl_ms: Some(veoveo_hub_sdk::PRIVATE_CATALOG_TTL_MS),
                cache_scope: Some(rmcp::model::CacheScope::Private),
                meta: degradation.into_meta(),
            });
        }
        // Select before any watch, cache or upstream work, using the same catalog epoch.
        let servers = self.catalog_servers(
            &context,
            &subject,
            HubDiscoverySurface::Tools,
            |capabilities| capabilities.tools,
        )?;
        let results = stream::iter(servers.into_iter().map(|server| {
            let context = &context;
            let subject = &subject;
            let server_slug = server.slug.clone();
            async move {
                let result = self
                    .server_tools(
                        &server,
                        catalog_generation,
                        authorization_fingerprint,
                        context,
                        subject,
                    )
                    .await;
                (server_slug, result)
            }
        }))
        .buffer_unordered(MAX_CONCURRENT_DISCOVERY)
        .collect::<Vec<_>>()
        .await;
        let denied = results
            .iter()
            .filter_map(|(_, result)| result.as_ref().ok())
            .map(|catalog| catalog.denied)
            .sum();
        let results = results
            .into_iter()
            .map(|(server, result)| (server, result.map(|catalog| catalog.items)))
            .collect();
        let (tools, degradation, errors) =
            isolate_discovery_failures(HubDiscoverySurface::Tools, results);
        for (server, error) in &errors {
            tracing::warn!(%server, %error, "isolated upstream tool discovery failure");
        }
        enforce_complete_discovery(HubDiscoverySurface::Tools, discovery_failure_mode, &errors)?;
        self.record_discovery(
            &subject,
            veoveo_hub_sdk::audit::DiscoveryKind::Tools,
            tools.iter().map(|tool| tool.name.to_string()).collect(),
            denied,
        )
        .await?;
        let page = super::catalog_pages::page(
            tools,
            request.as_ref(),
            super::execution_composition(&subject)?,
        )?;
        Ok(ListToolsResult {
            tools: page.items,
            next_cursor: page.next_cursor,
            result_type: Some(rmcp::model::ResultType::COMPLETE),
            ttl_ms: Some(veoveo_hub_sdk::PRIVATE_CATALOG_TTL_MS),
            cache_scope: Some(rmcp::model::CacheScope::Private),
            meta: degradation.into_meta(),
        })
    }

    /// The tools of one reachable server as `subject` sees them: discovery's list while
    /// it holds, or one read of that server.
    async fn server_tools(
        &self,
        server: &crate::registration::RegisteredServer,
        catalog_generation: u64,
        authorization_fingerprint: [u8; 32],
        context: &RequestContext<RoleServer>,
        subject: &AuthenticatedSubject,
    ) -> Result<AdmittedCatalog<rmcp::model::Tool>, McpError> {
        let hub = self.at(server);
        let catalog = hub.catalog.current();
        let key = DiscoveryCacheKey {
            catalog_generation,
            principal: subject.actor.id.clone(),
            authorization_fingerprint,
            server: server.slug.clone(),
            link: server.link().cloned(),
        };
        hub.ensure_discovery_watch(&key, context.peer.clone(), subject)
            .await?;
        if let Some(tools) = self.discovery.tools(&key).await {
            return Ok(tools);
        }
        let fetch = self.discovery.start_tools(key).await;
        let result = hub
            .discover_tools_for_server(&catalog, &server.slug, context, subject)
            .await;
        match (&result, fetch) {
            (Ok(tools), fetch) => {
                self.discovery
                    .store_tools(
                        fetch.map(|fetch| fetch.with_denied(tools.denied)),
                        tools.items.clone(),
                    )
                    .await;
            }
            (Err(_), Some(fetch)) => {
                self.discovery
                    .finish_failure(HubDiscoverySurface::Tools, fetch)
                    .await;
            }
            (Err(_), None) => {}
        }
        result
    }

    /// A view's call reaches only a tool linked to its App and visible to Apps, as that
    /// one server declares it to this person. Any other caller names no App.
    pub(super) async fn admit_app_caller(
        &self,
        server: &crate::registration::RegisteredServer,
        target: &str,
        context: &RequestContext<RoleServer>,
        subject: &AuthenticatedSubject,
    ) -> Result<Option<veoveo_hub_sdk::apps::AppUri>, McpError> {
        let Some(caller) = context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<crate::apps::AppCaller>())
        else {
            return Ok(None);
        };
        let tools = self
            .server_tools(
                server,
                self.catalog.snapshot().generation(),
                super::discovery_authorization_fingerprint(subject)?,
                context,
                subject,
            )
            .await?;
        if caller.allows(&tools.items, target) {
            return self
                .state
                .browser_viewer_for_tool(
                    &self.live_catalog.current(),
                    &self.profile_id,
                    subject,
                    caller.uri(),
                    server,
                )
                .await
                .map_err(|_| mcp_internal("the browser viewer authority could not be checked"));
        }
        tracing::info!(app = caller.uri(), tool = target, "App request refused");
        Err(mcp_invalid_params(format!(
            "the tool `{target}` is not linked to the App `{}`",
            caller.uri()
        )))
    }

    /// Share independent discovery and a bounded initial-settlement window.
    /// A slow optional server cannot hold the complete federated response.
    pub(super) async fn available_tools(
        &self,
        context: RequestContext<RoleServer>,
        subject: crate::AuthenticatedSubject,
    ) -> Result<(Vec<rmcp::model::Tool>, HubDiscovery, u32), McpError> {
        let snapshot = self.catalog.snapshot();
        let catalog_generation = snapshot.generation();
        let authorization_fingerprint = super::discovery_authorization_fingerprint(&subject)?;
        let mut keys = Vec::new();
        let mut cached_at_start = std::collections::BTreeMap::new();
        for server in self.catalog_servers(
            &context,
            &subject,
            HubDiscoverySurface::Tools,
            |capabilities| capabilities.tools,
        )? {
            let server_slug = server.slug.clone();
            let key = DiscoveryCacheKey {
                catalog_generation,
                principal: subject.actor.id.clone(),
                authorization_fingerprint,
                server: server_slug.clone(),
                link: server.link().cloned(),
            };
            let hub = self.at(&server);
            if hub.provisional_catalog(&key, &context, &subject).await {
                return match Box::pin(hub.discover_tools_for_server(
                    &hub.catalog.current(),
                    &server_slug,
                    &context,
                    &subject,
                ))
                .await
                {
                    Ok(discovered) => {
                        Ok((discovered.items, HubDiscovery::default(), discovered.denied))
                    }
                    Err(error) => {
                        tracing::warn!(server = %server_slug, %error, "isolated upstream tool discovery failure");
                        Ok((vec![], HubDiscovery::new([HubDiscoveryFailure {
                            server: server_slug, surface: HubDiscoverySurface::Tools,
                            code: veoveo_hub_sdk::hub::HubDiscoveryFailureCode::UpstreamUnavailable,
                        }]), 0))
                    }
                };
            }
            keys.push(key.clone());
            if self.discovery_watch_active(&key).await
                && let Some(items) = self.discovery.tools(&key).await
            {
                cached_at_start.insert(key, items);
                continue;
            }
            let Some(fetch) = self
                .discovery
                .begin(HubDiscoverySurface::Tools, key.clone())
                .await
            else {
                continue;
            };
            let catalog = hub.catalog.current();
            let context = context.clone();
            let subject = subject.clone();
            tokio::spawn(async move {
                let result = async {
                    hub.ensure_discovery_watch(&key, context.peer.clone(), &subject)
                        .await?;
                    hub.discover_tools_for_server(&catalog, &server_slug, &context, &subject)
                        .await
                }
                .await;
                match result {
                    Ok(discovered) => {
                        hub.discovery
                            .finish_tools(fetch.with_denied(discovered.denied), discovered.items)
                            .await;
                    }
                    Err(error) => {
                        hub.discovery
                            .finish_failure(HubDiscoverySurface::Tools, fetch)
                            .await;
                        tracing::warn!(
                            server = %server_slug,
                            %error,
                            "isolated upstream tool discovery failure"
                        );
                    }
                }
            });
        }
        self.discovery
            .settle(HubDiscoverySurface::Tools, &keys)
            .await;
        let mut tools = Vec::new();
        let mut failures = Vec::new();
        let mut denied = 0u32;
        for key in keys {
            let cached = match cached_at_start.remove(&key) {
                Some(items) => Some(items),
                None if self.discovery_watch_active(&key).await => self.discovery.tools(&key).await,
                None => None,
            };
            if let Some(mut cached) = cached {
                denied = denied.saturating_add(cached.denied);
                tools.append(&mut cached.items);
            } else {
                let code = self
                    .discovery
                    .missing_code(HubDiscoverySurface::Tools, &key)
                    .await;
                failures.push(HubDiscoveryFailure {
                    server: key.server,
                    surface: HubDiscoverySurface::Tools,
                    code,
                });
            }
        }
        Ok((tools, HubDiscovery::new(failures), denied))
    }

    async fn discover_tools_for_server(
        &self,
        catalog: &crate::HubCatalog,
        server_slug: &veoveo_hub_sdk::ServerSlug,
        context: &RequestContext<RoleServer>,
        subject: &crate::AuthenticatedSubject,
    ) -> Result<AdmittedCatalog<rmcp::model::Tool>, McpError> {
        let started = std::time::Instant::now();
        let manifest = catalog
            .server(server_slug)
            .ok_or_else(|| mcp_internal(format!("unknown profile server `{server_slug}`")))?;
        let upstream_tools = self
            .idempotent_upstream_request(
                server_slug,
                context.peer.clone(),
                subject,
                |upstream| async move { upstream.list_all_tools().await },
            )
            .await
            .map_err(RequestError::into_protocol)?;
        let upstream_ms = started.elapsed().as_millis();
        let mut tools = Vec::with_capacity(upstream_tools.len());
        let mut names = Vec::with_capacity(upstream_tools.len());
        let mut targets = Vec::with_capacity(upstream_tools.len());
        for tool in upstream_tools {
            let local_tool = LocalToolName::parse(tool.name.as_ref()).map_err(|err| {
                mcp_internal(format!("upstream exposed invalid tool name: {err}"))
            })?;
            targets.push(crate::control_plane::PolicyTarget::Tool {
                server: server_slug.clone(),
                tool: local_tool.clone(),
            });
            let hub_name = catalog
                .project_tool_name(manifest, &local_tool)
                .map_err(|err| mcp_internal(format!("failed to project tool name: {err}")))?;
            names.push((local_tool, hub_name));
            tools.push(tool);
        }
        let authorization_started = std::time::Instant::now();
        let allowed = self
            .allows_catalog_targets(context, HubAction::ToolsList, targets)
            .await?;
        let mut admitted_names = BTreeMap::new();
        let mut repeated = std::collections::BTreeSet::new();
        for ((local, projected), allowed) in names.iter().zip(&allowed) {
            if *allowed
                && admitted_names
                    .insert(local.clone(), projected.clone())
                    .is_some()
            {
                repeated.insert(local.clone());
            }
        }
        for name in repeated {
            admitted_names.remove(&name);
        }
        let mut tool_links = Vec::new();
        for (position, (tool, (_, projected))) in tools.iter_mut().zip(names).enumerate() {
            tool_links.extend(
                project_tool_resource_metadata(manifest, tool, &admitted_names)?
                    .into_iter()
                    .map(|(key, target)| ((position, key), target)),
            );
            tool.name = Cow::Owned(projected.to_string());
        }
        let (links, link_targets): (Vec<_>, Vec<_>) = tool_links
            .into_iter()
            .filter(|((position, _), _)| allowed[*position])
            .unzip();
        if !links.is_empty() {
            let visible_links = self
                .allows_catalog_targets(context, HubAction::ResourcesRead, link_targets)
                .await?;
            for ((position, key), visible) in links.into_iter().zip(visible_links) {
                if !visible && let Some(meta) = &mut tools[position].meta {
                    meta.0.remove(&key);
                    if meta.0.is_empty() {
                        tools[position].meta = None;
                    }
                }
            }
        }
        if started.elapsed() >= std::time::Duration::from_millis(100) {
            tracing::info!(server = %server_slug, surface = "tools",
                count = tools.len(), upstream_ms,
                authorization_ms = authorization_started.elapsed().as_millis(),
                total_ms = started.elapsed().as_millis(), "slow MCP catalog discovery");
        }
        let denied: u32 = allowed
            .iter()
            .filter(|allowed| !**allowed)
            .count()
            .try_into()
            .map_err(|_| mcp_internal("catalog exceeds audit count range"))?;
        Ok(AdmittedCatalog {
            denied,
            items: tools
                .into_iter()
                .zip(allowed)
                .filter_map(|(tool, allowed)| allowed.then_some(tool))
                .collect(),
        })
    }

    /// Only a typed actions reply needs another view of discovery. Stay on
    /// this provider, recheck the current generation and grants after the
    /// bounded read, and withhold choices if the view cannot be established.
    async fn admitted_action_bindings(
        &self,
        original: &crate::registration::RegisteredServer,
        projection: &crate::HubToolProjection,
        context: &RequestContext<RoleServer>,
        subject: &AuthenticatedSubject,
    ) -> Option<veoveo_hub_sdk::ontology::OntologyActionsLink> {
        use veoveo_hub_sdk::ontology::{EXTENSION_ID, OntologyActionsLink};
        let deadline = std::time::Duration::from_secs(3);
        tokio::time::timeout(
            deadline,
            Box::pin(async {
                let snapshot = self.catalog.snapshot();
                let generation = snapshot.generation();
                if self.live_catalog.snapshot().generation() != generation {
                    return None;
                }
                let manifest = snapshot.catalog().routed_server(
                    &subject.principal,
                    &projection.server,
                    projection.link.as_ref(),
                )?;
                if manifest.deployment != original.deployment {
                    return None;
                }
                let name = projection.hub_name().ok()?;
                let fingerprint = super::discovery_authorization_fingerprint(subject).ok()?;
                let listing = Box::pin(self.server_tools(
                    manifest,
                    generation,
                    fingerprint,
                    context,
                    subject,
                ))
                .await
                .ok()?;
                let mut readers = listing
                    .items
                    .iter()
                    .filter(|tool| tool.name.as_ref() == name.as_str());
                let reader = readers.next()?;
                if readers.next().is_some() {
                    return None;
                }
                let mut marker: OntologyActionsLink =
                    serde_json::from_value(reader.meta.as_ref()?.get(EXTENSION_ID)?.clone())
                        .ok()?;
                marker.validate(&name).ok()?;
                let mut targets = vec![crate::control_plane::PolicyTarget::Tool {
                    server: projection.server.clone(),
                    tool: projection.tool.clone(),
                }];
                for binding in &marker.bindings {
                    let target = crate::HubToolProjection::parse(&binding.target_tool).ok()?;
                    if target.server != projection.server || target.link != projection.link {
                        return None;
                    }
                    targets.push(crate::control_plane::PolicyTarget::Tool {
                        server: target.server,
                        tool: target.tool,
                    });
                }
                let decisions = self
                    .allows_catalog_targets(context, HubAction::ToolsList, targets)
                    .await
                    .ok()?;
                if decisions.first() != Some(&true)
                    || self.live_catalog.snapshot().generation() != generation
                {
                    return None;
                }
                marker.bindings = marker
                    .bindings
                    .into_iter()
                    .zip(decisions.into_iter().skip(1))
                    .filter_map(|(binding, allowed)| allowed.then_some(binding))
                    .collect();
                marker.validate(&name).ok()?;
                Some(marker)
            }),
        )
        .await
        .ok()
        .flatten()
    }

    /// The server and tool `name` names. A server this operation's selection serves no
    /// instance of is refused with the cause.
    fn tool_projection(
        &self,
        catalog: &crate::HubCatalog,
        name: &str,
    ) -> Result<crate::HubToolProjection, McpError> {
        let unavailable = veoveo_hub_sdk::hub::HubToolName::parse(name)
            .ok()
            .and_then(|name| crate::HubToolProjection::parse(&name).ok())
            .and_then(|projection| self.unavailable.get_key_value(&projection.server));
        match unavailable {
            Some((server, cause)) => Err(mcp_invalid_params(format!(
                "server `{server}` is unavailable: {cause}"
            ))),
            None => parse_hub_tool(catalog, name),
        }
    }

    /// Call the tool `request` names on the server, or the runner of the link, it names.
    /// A link the caller holds no grant on, or that the selected branch lacks, names a
    /// tool its server did not declare.
    pub(super) async fn handle_call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, RequestError> {
        let catalog = self.catalog.current();
        let projection = self.tool_projection(&catalog, &request.name)?;
        let subject = self.authenticated(&context)?;
        let Some(server) = catalog
            .routed_server(
                &subject.principal,
                &projection.server,
                projection.link.as_ref(),
            )
            .cloned()
        else {
            // Named as the caller wrote it.
            let written = match projection.link {
                Some(link) => super::authorization::Written::LinkedTool {
                    server: projection.server,
                    link,
                    tool: projection.tool,
                },
                None => super::authorization::Written::Target(
                    crate::control_plane::PolicyTarget::Tool {
                        server: projection.server,
                        tool: projection.tool,
                    },
                ),
            };
            return Err(self
                .refuse_undeclared(&subject, HubAction::ToolsCall, written)
                .await
                .into());
        };
        self.admit_script_check(&context, &subject, &server, &projection.tool)?;
        // Boxed, as is the call below: these futures are large, and nesting them would
        // overflow a worker's stack in a debug build.
        let app =
            Box::pin(self.admit_app_caller(&server, &request.name, &context, &subject)).await?;
        Box::pin(
            self.at(&server)
                .call_routed_tool(request, context, projection, app),
        )
        .await
    }

    async fn call_routed_tool(
        &self,
        mut request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
        projection: crate::HubToolProjection,
        app: Option<veoveo_hub_sdk::apps::AppUri>,
    ) -> Result<CallToolResponse, RequestError> {
        let catalog = self.catalog.current();
        let (subject, _) = self
            .authorize_tool(
                &context,
                HubAction::ToolsCall,
                projection.server.clone(),
                projection.tool.clone(),
            )
            .await?;
        let started = Instant::now();
        let response = async {
            let _upstream_timer = crate::request_observation::StageTimer::start(
                crate::request_observation::RequestStage::Upstream,
            );
            restore_request_meta(&mut request, &context.meta);
            project_call_selection(&mut request,projection.link.as_ref());
            let action_selection=request.arguments.as_ref().filter(|args|args.len()<=3&&args.contains_key("subject")).and_then(|args|{
                use serde::Deserialize as _;
                veoveo_hub_sdk::ontology::ActionSelection::deserialize(serde::de::value::MapDeserializer::<_,serde_json::Error>::new(args.iter().map(|(key,value)|(key.as_str(),value)))).ok()
            });
            let reported_session = request.meta.as_ref()
                .and_then(|meta| meta.get("ai.opencode/sessionID"))
                .and_then(Value::as_str)
                .and_then(|value| reported_session(&subject, value));
            request.name = Cow::Owned(projection.tool.to_string());

            let downstream_tasks = context
                .meta
                .client_capabilities()
                .is_some_and(|capabilities| capabilities.supports_tasks());
            let project_tasks =
                downstream_tasks && self.client_allows_task_projection(&subject).await?;
            let direct_adapter = self.client_uses_direct_task_call_adapter(&subject).await?;
            let server_supports_tasks = catalog
                .profile_server(&self.profile_id, &projection.server)
                .is_some_and(|(_, server)| server.capabilities.tasks);
            let effective_tasks = server_supports_tasks && (project_tasks || direct_adapter);
            let downstream_progress_token = context.meta.get_progress_token();
            let upstream = self
                .connect_upstream(
                    &projection.server,
                    Some(context.peer.clone()),
                    &subject,
                    effective_tasks,
                    app,
                )
                .await?;
            let handle = upstream
                .peer
                .send_cancellable_request(
                    ClientRequest::CallToolRequest(CallToolRequest::new(request)),
                    PeerRequestOptions::no_options(),
                )
                .await
                .map_err(RequestError::from)?;
            if let Some(downstream_token) = downstream_progress_token {
                self.progress_tokens
                    .register(
                        &self.profile_id,
                        &subject.principal.id,
                        &projection.server,
                        handle.progress_token.clone(),
                        downstream_token,
                    )
                    .await;
            }
            let upstream_token = handle.progress_token.clone();
            let result = handle.await_response().await.map_err(RequestError::from);
            self.progress_tokens
                .remove_token(
                    &self.profile_id,
                    &subject.principal.id,
                    &projection.server,
                    &upstream_token,
                )
                .await;

            match result? {
                ServerResult::CallToolResult(mut result) => {
                    let manifest = catalog.server(&projection.server).ok_or_else(|| {
                        mcp_internal(format!("unknown tool server `{}`", projection.server))
                    })?;
                    if let Some(marker)=semantic_result(&result)?{
                        let admitted=if marker.actions(){
                            Box::pin(self.admitted_action_bindings(manifest,&projection,&context,&subject)).await
                        }else{None};
                        project_semantic_result(manifest,&projection.tool,&mut result,marker,admitted.as_ref(),action_selection.as_ref())?;
                    }
                    project_call_tool_resource_uris(manifest, &mut result)?;
                    // An ordinary call may start a Task in the background, which its
                    // result names; the Hub records it as a Task tool's Task.
                    if let Some(source_task_id) = related_task(&result)? {
                        if !server_supports_tasks {
                            return Err(mcp_internal(
                                "the server's result names a related task, but the server declares no Tasks",
                            )
                            .into());
                        }
                        let started = upstream
                            .peer
                            .get_task(rmcp::model::GetTaskParams::new(source_task_id.clone()))
                            .await
                            .map_err(RequestError::from)?
                            .task
                            .task;
                        if started.task_id != source_task_id {
                            return Err(mcp_internal(
                                "the server answered for another Task than its result's related task",
                            )
                            .into());
                        }
                        let canonical = self
                            .record_task_route(
                                &subject,
                                &projection.server,
                                source_task_id,
                                started.ttl_ms,
                                reported_session.clone(),
                            )
                            .await?;
                        set_related_task_meta(&mut result.meta, canonical);
                    }
                    Ok(CallToolResponse::Complete(result))
                }
                ServerResult::InputRequiredResult(result) => {
                    Ok(CallToolResponse::InputRequired(result))
                }
                ServerResult::CreateTaskResult(created) if project_tasks => {
                    let created = self
                        .project_created_task(&subject, &projection.server, created, reported_session.clone())
                        .await?;
                    Ok(CallToolResponse::Task(created))
                }
                ServerResult::CreateTaskResult(created) if direct_adapter => {
                    let source_task_id = created.task.task_id.clone();
                    let projected = self
                        .project_created_task(&subject, &projection.server, created, reported_session.clone())
                        .await?;
                    let canonical_task_id = projected.task.task_id;
                    let detailed = await_terminal_task(
                        &upstream.peer,
                        source_task_id,
                        context.ct.clone(),
                        projected.task.poll_interval_ms,
                    )
                    .await?;
                    let mut result = completed_tool_result(detailed)?;
                    let manifest = catalog.server(&projection.server).ok_or_else(|| {
                        mcp_internal(format!("unknown tool server `{}`", projection.server))
                    })?;
                    if semantic_result(&result)?.is_some(){return Err(mcp_internal("semantic result requires a synchronous tool").into());}
                    project_call_tool_resource_uris(manifest, &mut result)?;
                    result.meta = Some(related_task_meta(canonical_task_id));
                    Ok(CallToolResponse::Complete(result))
                }
                ServerResult::CreateTaskResult(_) => {
                    Err(McpError::missing_required_client_capability(
                        rmcp::model::ClientCapabilities::builder()
                            .enable_tasks()
                            .build(),
                    )
                    .into())
                }
                other => Err(unexpected_upstream_response("tools/call", other).into()),
            }
        }
        .await;
        let (result_kind, mcp_error_code) = tool_call_result_kind(&response);
        let failed = matches!(
            result_kind,
            ToolResultKind::ErrorResult | ToolResultKind::ProtocolError
        );
        let audit = crate::audit::hub_audit();
        let completion = ToolCompletion {
            result: result_kind,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or((1u64 << 53) - 1),
            error_code: mcp_error_code,
            invocation: Some(subject.audit_invocation()),
        };
        // A runner's tool is recorded as the caller named it, with its link.
        let target = match projection.link {
            Some(link) => veoveo_hub_sdk::audit::McpTarget::LinkedTool {
                server: projection.server,
                link,
                tool: projection.tool,
            },
            None => veoveo_hub_sdk::audit::McpTarget::Tool {
                server: projection.server,
                tool: projection.tool,
            },
        };
        let draft = target
            .audit_target()
            .map_err(anyhow::Error::from)
            .and_then(|target| Ok((target, audit.detail(&completion)?)))
            .and_then(|(target, detail)| {
                let draft = subject.audit_draft(
                    detail,
                    if failed {
                        AuditOutcome::Failure
                    } else {
                        AuditOutcome::Success
                    },
                );
                let draft = if failed {
                    draft.reason(crate::audit::HubReason::UpstreamFailure.into())
                } else {
                    draft
                };
                Ok(draft.target(target).build()?)
            });
        match draft {
            Ok(draft) => {
                self.state
                    .audit_writer()
                    .await
                    .record_completion(draft)
                    .await
            }
            Err(error) => {
                tracing::error!(%error, request_id=%subject.audit.id, "tool completion audit attribution failed")
            }
        }
        response
    }

    async fn project_created_task(
        &self,
        subject: &AuthenticatedSubject,
        server: &veoveo_hub_sdk::ServerSlug,
        mut created: CreateTaskResult,
        reported_session: Option<veoveo_types::Sha256Digest>,
    ) -> Result<CreateTaskResult, McpError> {
        let canonical = self
            .record_task_route(
                subject,
                server,
                created.task.task_id.clone(),
                created.task.ttl_ms,
                reported_session,
            )
            .await?;
        created.task.task_id = canonical.clone();
        created.meta = Some(related_task_meta(canonical));
        Ok(created)
    }

    /// Records the route of the Task `source_task_id` that `server` created for the
    /// subject's call, a Task tool's Task or one an ordinary call started, and returns its
    /// canonical identifier.
    async fn record_task_route(
        &self,
        subject: &AuthenticatedSubject,
        server: &veoveo_hub_sdk::ServerSlug,
        source_task_id: String,
        ttl_ms: Option<u64>,
        reported_session: Option<veoveo_types::Sha256Digest>,
    ) -> Result<String, McpError> {
        let authority_digest = veoveo_types::Sha256Digest::from_bytes(
            invocation_authorization_fingerprint(&subject.actor, &subject.authority)?,
        );
        // A server that calls other servers may call them from this Task for its caller.
        // A child Task, one another server's call created, acts for the same caller with
        // that call's servers, and names the Task the call came from as its parent.
        let catalog = self.catalog.current();
        let registered = catalog
            .server(server)
            .ok_or_else(|| mcp_internal("Task deployment is not selected"))?;
        let uses_others = !registered.authorization.uses.is_empty();
        let delegated_caller = if uses_others {
            let caller = veoveo_hub_sdk::DelegatedCaller {
                client: subject.access_token.oauth_client_id.clone(),
                actor: subject.actor.clone(),
                authority: subject.authority.clone(),
                request_context: subject
                    .request_context()
                    .map_err(|error| mcp_internal(error.to_string()))?,
                delegation_context: None,
            };
            Some(match &subject.delegation {
                Some(delegation) => delegation.child_caller(caller),
                None => caller,
            })
        } else {
            None
        };
        let parent = subject
            .delegation
            .as_ref()
            .and_then(crate::delegation::SubjectDelegation::delegating_task);
        // Boxed: recording a child reads its parent's state, and this future is large.
        let (canonical, _) = Box::pin(
            self.state.create_task_route(HubTaskRouteDraft {
                tenant: subject.authority.tenant.clone(),
                profile: self.profile_id.clone(),
                server: server.clone(),
                deployment: registered.deployment,
                execution: subject
                    .execution
                    .clone()
                    .ok_or_else(|| mcp_internal("Task execution capture is missing"))?,
                source_task_id,
                authority_digest,
                ownership: crate::state::HubTaskOwnership::from_invocation(
                    &subject.actor,
                    &subject.authority,
                ),
                ttl_ms,
                delegated_caller,
                parent,
                observation: TaskAttribution {
                    installed: registered.branch.is_none() && registered.runner.is_none(),
                    client: Some(subject.access_token.oauth_client_id.clone()),
                    request_id: Some(subject.audit.id),
                    trace_id: Some(subject.audit.trace_id.clone()),
                    reported_session,
                },
            }),
        )
        .await
        .map_err(|error| mcp_internal(format!("failed to persist hub task route: {error}")))?;
        Ok(canonical.to_string())
    }
}

/// The Task an ordinary call's result names in `_meta["io.modelcontextprotocol/related-task"]`:
/// none, or exactly one Task identifier. Any other value, such as several Tasks, is the
/// server's protocol error.
fn related_task(result: &CallToolResult) -> Result<Option<String>, McpError> {
    let Some(related) = result
        .meta
        .as_ref()
        .and_then(|meta| meta.get(RELATED_TASK_META_KEY))
    else {
        return Ok(None);
    };
    match related.as_object() {
        Some(related) if related.len() == 1 => match related.get("taskId") {
            Some(Value::String(task)) if !task.is_empty() => Ok(Some(task.clone())),
            _ => Err(malformed_related_task()),
        },
        _ => Err(malformed_related_task()),
    }
}

fn malformed_related_task() -> McpError {
    mcp_internal("the server's result names a related task that is not one Task identifier")
}

fn tool_call_result_kind(
    response: &Result<CallToolResponse, RequestError>,
) -> (ToolResultKind, Option<i32>) {
    match response {
        Ok(CallToolResponse::Complete(result)) if result.is_error == Some(true) => {
            (ToolResultKind::ErrorResult, None)
        }
        Ok(CallToolResponse::Complete(_)) => (ToolResultKind::Complete, None),
        Ok(CallToolResponse::InputRequired(_)) => (ToolResultKind::InputRequired, None),
        Ok(CallToolResponse::Task(_)) => (ToolResultKind::TaskCreated, None),
        Ok(_) => (ToolResultKind::OtherResponse, None),
        Err(error) => (ToolResultKind::ProtocolError, Some(error.protocol().code.0)),
    }
}

fn restore_request_meta(
    request: &mut CallToolRequestParams,
    context_meta: &rmcp::model::RequestMetaObject,
) {
    if context_meta.is_empty() {
        return;
    }
    request
        .meta
        .get_or_insert_with(rmcp::model::RequestMetaObject::new)
        .extend(sanitized_request_meta(context_meta));
}

fn project_call_selection(
    request: &mut CallToolRequestParams,
    link: Option<&veoveo_hub_sdk::hub::LinkName>,
) {
    use veoveo_hub_sdk::hub::{HUB_META_KEY, HubCallSelection};
    if let Some(meta) = &mut request.meta {
        meta.0
            .0
            .retain(|key, _| !key.eq_ignore_ascii_case(HUB_META_KEY));
    }
    if let Some(link) = link {
        request
            .meta
            .get_or_insert_with(rmcp::model::RequestMetaObject::new)
            .insert(
                HUB_META_KEY.to_owned(),
                serde_json::to_value(HubCallSelection { link: link.clone() })
                    .expect("typed projection hint"),
            );
    }
}

async fn await_terminal_task(
    peer: &Peer<RoleClient>,
    task_id: String,
    cancellation: tokio_util::sync::CancellationToken,
    initial_poll_interval_ms: Option<u64>,
) -> Result<DetailedTask, RequestError> {
    let mut poll_interval_ms = initial_poll_interval_ms.unwrap_or(1_000).clamp(100, 30_000);
    loop {
        let current = peer
            .get_task(rmcp::model::GetTaskParams::new(task_id.clone()))
            .await
            .map_err(RequestError::from)?
            .task;
        if current.status().is_terminal() {
            return Ok(current);
        }
        poll_interval_ms = current
            .task
            .poll_interval_ms
            .unwrap_or(poll_interval_ms)
            .clamp(100, 30_000);
        tokio::select! {
            () = cancellation.cancelled() => {
                let _ = peer.cancel_task(rmcp::model::CancelTaskParams::new(task_id)).await;
                return Err(McpError::invalid_request("task wait was cancelled", None).into());
            }
            () = tokio::time::sleep(std::time::Duration::from_millis(poll_interval_ms)) => {}
        }
    }
}

pub(super) fn completed_tool_result(task: DetailedTask) -> Result<CallToolResult, McpError> {
    match task.payload {
        TaskPayload::Completed { result } => {
            serde_json::from_value(Value::Object(result)).map_err(|error| {
                mcp_internal(format!(
                    "upstream task result was not a tool result: {error}"
                ))
            })
        }
        TaskPayload::Failed { error } => {
            let error = serde_json::from_value(Value::Object(error)).map_err(|decode| {
                mcp_internal(format!("upstream task error was malformed: {decode}"))
            })?;
            Err(error)
        }
        TaskPayload::Cancelled => Err(McpError::invalid_request("task was cancelled", None)),
        TaskPayload::Working | TaskPayload::InputRequired { .. } => {
            Err(mcp_internal("task result requested before completion"))
        }
        _ => Err(mcp_internal(
            "upstream returned an unsupported task payload",
        )),
    }
}

pub(super) fn project_detailed_task_resource_uris(
    manifest: &crate::registration::RegisteredServer,
    task: &mut DetailedTask,
) -> Result<(), McpError> {
    let TaskPayload::Completed { result } = &mut task.payload else {
        return Ok(());
    };
    let mut tool_result: CallToolResult = serde_json::from_value(Value::Object(result.clone()))
        .map_err(|error| {
            mcp_internal(format!(
                "upstream completed task result was not a tool result: {error}"
            ))
        })?;
    if semantic_result(&tool_result)?.is_some() {
        return Err(mcp_internal("semantic result requires a synchronous tool"));
    }
    project_call_tool_resource_uris(manifest, &mut tool_result)?;
    *result = serde_json::to_value(tool_result)
        .map_err(|error| mcp_internal(format!("failed to encode projected task result: {error}")))?
        .as_object()
        .cloned()
        .ok_or_else(|| mcp_internal("projected task result was not an object"))?;
    Ok(())
}

pub(super) fn rewrite_detailed_task_id(task: &mut DetailedTask, canonical_task_id: &str) {
    task.task.task_id = canonical_task_id.to_owned();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_names_at_most_one_related_task_by_its_identifier() {
        let named = |related: Value| {
            let mut result = CallToolResult::structured(serde_json::json!({}));
            let mut meta = rmcp::model::JsonObject::new();
            meta.insert(RELATED_TASK_META_KEY.to_owned(), related);
            result.meta = Some(rmcp::model::MetaObject(meta));
            related_task(&result)
        };
        assert_eq!(
            related_task(&CallToolResult::structured(serde_json::json!({}))).unwrap(),
            None
        );
        assert_eq!(
            named(serde_json::json!({"taskId": "task-1"})).unwrap(),
            Some("task-1".to_owned())
        );
        for malformed in [
            serde_json::json!("task-1"),
            serde_json::json!({}),
            serde_json::json!({"taskId": ""}),
            serde_json::json!({"taskId": 7}),
            serde_json::json!({"taskId": "task-1", "other": "task-2"}),
            serde_json::json!([{"taskId": "task-1"}, {"taskId": "task-2"}]),
        ] {
            let refused = named(malformed.clone()).unwrap_err();
            assert_eq!(
                refused.code,
                rmcp::model::ErrorCode::INTERNAL_ERROR,
                "{malformed}"
            );
            assert!(
                refused.message.contains("not one Task identifier"),
                "{malformed}"
            );
        }
    }

    #[test]
    fn tool_call_audit_distinguishes_domain_and_protocol_failures() {
        let domain_failure = Ok(CallToolResponse::Complete(CallToolResult::error(vec![])));
        assert_eq!(
            tool_call_result_kind(&domain_failure),
            (ToolResultKind::ErrorResult, None)
        );
        let protocol_failure = Err(McpError::invalid_params("bad arguments", None).into());
        assert_eq!(
            tool_call_result_kind(&protocol_failure),
            (
                ToolResultKind::ProtocolError,
                Some(rmcp::model::ErrorCode::INVALID_PARAMS.0)
            )
        );
    }

    #[test]
    fn caller_projection_hint_is_replaced_by_selected_link_or_removed() {
        use serde_json::json;
        use veoveo_hub_sdk::hub::{HUB_META_KEY, LinkName};
        let mut request = CallToolRequestParams::new("fixture__read");
        let mut meta = rmcp::model::RequestMetaObject::new();
        meta.insert(HUB_META_KEY.to_owned(), json!({"link":"forged"}));
        meta.insert("example.test/other".into(), json!(true));
        request.meta = Some(meta);
        project_call_selection(&mut request, Some(&LinkName::parse("selected").unwrap()));
        assert_eq!(
            request.meta.as_ref().unwrap().get(HUB_META_KEY),
            Some(&json!({"link":"selected"}))
        );
        project_call_selection(&mut request, None);
        assert!(request.meta.as_ref().unwrap().get(HUB_META_KEY).is_none());
        assert_eq!(
            request.meta.as_ref().unwrap().get("example.test/other"),
            Some(&json!(true))
        );
    }

    #[test]
    fn request_context_metadata_is_restored_before_upstream_projection() {
        let mut request = CallToolRequestParams::new("upstream__forecast");
        let mut context_meta = rmcp::model::RequestMetaObject::new();
        context_meta.set_traceparent("00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01");

        restore_request_meta(&mut request, &context_meta);

        assert_eq!(
            request
                .meta
                .as_ref()
                .and_then(|meta| meta.get_traceparent()),
            context_meta.get_traceparent()
        );
    }
}
