use super::http_response::RequestError;
use crate::contract::HubAction;
use rmcp::{
    model::{
        ErrorData as McpError, ListResourceTemplatesResult, ListResourcesResult,
        PaginatedRequestParams, ReadResourceResult, ResourceContents, ResourceTemplate,
        TaskPayload,
    },
    service::{RequestContext, RoleServer},
};
use veoveo_hub_sdk::HubDiscoveryMetadata;
use veoveo_hub_sdk::hub::HubDiscovery;
use veoveo_hub_sdk::hub::{HubDiscoveryFailure, HubDiscoverySurface};
use veoveo_hub_sdk::{HUB_TASK_RESOURCE_TEMPLATE, HubTaskStatus, HubTaskStatusDocument};

use crate::mcp_support::{
    mcp_internal, mcp_invalid_params, project_listed_resource, project_listed_resource_uri,
    project_resource_templates, resource_policy_target, resource_template_policy_target,
};

use super::tools::{project_detailed_task_resource_uris, rewrite_detailed_task_id};
use super::{
    HubMcp,
    discovery::{AdmittedCatalog, DiscoveredResource, DiscoveryCacheKey},
};

impl HubMcp {
    pub(super) async fn handle_list_resources(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let subject = self.authenticated(&context)?;
        let (resources, degradation, denied) =
            self.available_resources(context, subject.clone()).await?;
        self.record_discovery(
            &subject,
            veoveo_hub_sdk::audit::DiscoveryKind::Resources,
            resources
                .iter()
                .map(|resource| resource.uri.clone())
                .collect(),
            denied,
        )
        .await?;
        let page = super::catalog_pages::page(
            resources,
            request.as_ref(),
            super::execution_composition(&subject)?,
        )?;
        Ok(ListResourcesResult {
            resources: page.items,
            next_cursor: page.next_cursor,
            result_type: Some(rmcp::model::ResultType::COMPLETE),
            // A second list on the same connection is also a recheck of the
            // current grant and serving revision. Only cache provider descriptors.
            ttl_ms: Some(0),
            cache_scope: Some(rmcp::model::CacheScope::Private),
            meta: degradation.into_meta(),
        })
    }

    /// Return the per-server results already known for this caller and start each
    /// missing discovery independently. A non-responsive server therefore never
    /// participates in the latency of this list response. Successful background
    /// completions publish a matching list-change event through the shared cache.
    pub(super) async fn available_resources(
        &self,
        context: RequestContext<RoleServer>,
        subject: crate::AuthenticatedSubject,
    ) -> Result<(Vec<rmcp::model::Resource>, HubDiscovery, u32), McpError> {
        let snapshot = self.catalog.snapshot();
        let catalog_generation = snapshot.generation();
        let authorization_fingerprint = super::discovery_authorization_fingerprint(&subject)?;
        let mut providers = std::collections::BTreeMap::new();
        let mut keys = Vec::new();
        let mut cached_at_start = std::collections::BTreeMap::new();
        for server in
            self.catalog_servers(&context, &subject, HubDiscoverySurface::Resources, |_| true)?
        {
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
                return match Box::pin(hub.discover_resources_for_server(
                    &hub.catalog.current(),
                    &server_slug,
                    &context,
                    &subject,
                ))
                .await
                {
                    Ok(discovered) => Ok((
                        discovered
                            .items
                            .into_iter()
                            .filter(|item| item.listed && !requests_source(&item.resource))
                            .map(|item| item.resource)
                            .collect(),
                        HubDiscovery::default(),
                        discovered.denied,
                    )),
                    Err(error) => {
                        tracing::warn!(server = %server_slug, %error, "isolated upstream resource discovery failure");
                        Ok((vec![], HubDiscovery::new([HubDiscoveryFailure {
                            server: server_slug, surface: HubDiscoverySurface::Resources,
                            code: veoveo_hub_sdk::hub::HubDiscoveryFailureCode::UpstreamUnavailable,
                        }]), 0))
                    }
                };
            }
            providers.insert(key.clone(), server.deployment);
            keys.push(key.clone());
            if self.discovery_watch_active(&key).await
                && let Some(items) = self.discovery.resources(&key).await
            {
                cached_at_start.insert(key, items);
                continue;
            }
            let Some(fetch) = self
                .discovery
                .begin(HubDiscoverySurface::Resources, key.clone())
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
                    hub.discover_resources_for_server(&catalog, &server_slug, &context, &subject)
                        .await
                }
                .await;
                match result {
                    Ok(discovered) => {
                        hub.discovery
                            .finish_resource_routes(
                                fetch.with_denied(discovered.denied),
                                discovered.items,
                            )
                            .await;
                    }
                    Err(error) => {
                        hub.discovery
                            .finish_failure(HubDiscoverySurface::Resources, fetch)
                            .await;
                        tracing::warn!(
                            server = %server_slug,
                            %error,
                            "isolated upstream resource discovery failure"
                        );
                    }
                }
            });
        }
        self.discovery
            .settle(HubDiscoverySurface::Resources, &keys)
            .await;
        let mut resources = Vec::new();
        let mut failures = Vec::new();
        let mut denied = 0u32;
        let mut bindings = None;
        for key in keys {
            let cached = match cached_at_start.remove(&key) {
                Some(items) => Some(items),
                None if self.discovery_watch_active(&key).await => {
                    self.discovery.resources(&key).await
                }
                None => None,
            };
            if let Some(cached) = cached {
                denied = denied.saturating_add(cached.denied);
                // The runners of a linked server share its Apps: each `ui://` resource is
                // listed once, from the first runner by link.
                for mut resource in cached.items {
                    if requests_source(&resource) {
                        // The cache contains only the provider's declaration. Recompute the
                        // caller's native grant and the applied generation on each list.
                        if bindings.is_none() {
                            bindings =
                                Some(self.readable_sources(snapshot.catalog(), &subject).await?);
                        }
                        let source = bindings
                            .as_ref()
                            .and_then(|rows| rows.get(&providers[&key]));
                        if !bind_source(&mut resource, source) {
                            denied = denied.saturating_add(1);
                            continue;
                        }
                    }
                    if !resources
                        .iter()
                        .any(|listed: &rmcp::model::Resource| listed.uri == resource.uri)
                    {
                        resources.push(resource);
                    }
                }
            } else {
                let code = self
                    .discovery
                    .missing_code(HubDiscoverySurface::Resources, &key)
                    .await;
                failures.push(HubDiscoveryFailure {
                    server: key.server,
                    surface: HubDiscoverySurface::Resources,
                    code,
                });
            }
        }
        Ok((resources, HubDiscovery::new(failures), denied))
    }

    async fn readable_sources(
        &self,
        catalog: &crate::HubCatalog,
        subject: &crate::AuthenticatedSubject,
    ) -> Result<
        std::collections::BTreeMap<
            veoveo_hub_sdk::DeploymentId,
            veoveo_hub_sdk::publication::ServingSource,
        >,
        McpError,
    > {
        use veoveo_hub_sdk::{publication::ServingSource, registration::RepositoryId};
        let selected = catalog.registrations();
        let rows = crate::factory::serving_sources(self.state.platform_store(), selected)
            .await
            .map_err(|_| mcp_internal("serving provenance unavailable"))?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let repository = RepositoryId::parse(row.repository).ok()?;
                catalog.repository_grant(&subject.principal, &repository)?;
                let deployment = row.deployment;
                let server = selected.deployment(&deployment)?.slug.clone();
                Some((
                    deployment,
                    ServingSource {
                        repository,
                        server,
                        deployment,
                        branch: row.branch,
                        revision: row.revision.as_str().to_owned(),
                    },
                ))
            })
            .collect())
    }

    pub(super) async fn discover_resources_for_server(
        &self,
        catalog: &crate::HubCatalog,
        server_slug: &veoveo_hub_sdk::ServerSlug,
        context: &RequestContext<RoleServer>,
        subject: &crate::AuthenticatedSubject,
    ) -> Result<AdmittedCatalog<DiscoveredResource>, McpError> {
        let started = std::time::Instant::now();
        let manifest = catalog
            .server(server_slug)
            .ok_or_else(|| mcp_internal(format!("unknown profile server `{server_slug}`")))?;
        let upstream_resources = self
            .idempotent_upstream_request(
                server_slug,
                context.peer.clone(),
                subject,
                |upstream| async move { upstream.list_all_resources().await },
            )
            .await
            .map_err(RequestError::into_protocol)?;
        let upstream_ms = started.elapsed().as_millis();
        let mut resources = Vec::with_capacity(upstream_resources.len());
        let mut targets = Vec::with_capacity(upstream_resources.len());
        for mut resource in upstream_resources {
            let projection = self.project_upstream_resource(server_slug, &resource.uri)?;
            project_listed_resource_uri(manifest, &mut resource)?;
            project_listed_resource(&mut resource, &projection);
            targets.push(resource_policy_target(
                projection.server,
                projection.upstream_uri.as_str(),
            )?);
            resources.push(DiscoveredResource {
                resource,
                upstream_uri: projection.upstream_uri,
                listed: false,
            });
        }
        let authorization_started = std::time::Instant::now();
        let allowed = self
            .allows_catalog_targets(context, HubAction::ResourcesList, targets)
            .await?;
        if started.elapsed() >= std::time::Duration::from_millis(100) {
            tracing::info!(server = %server_slug, surface = "resources",
                count = resources.len(), upstream_ms,
                authorization_ms = authorization_started.elapsed().as_millis(),
                total_ms = started.elapsed().as_millis(), "slow MCP catalog discovery");
        }
        let denied = allowed
            .iter()
            .filter(|allowed| !**allowed)
            .count()
            .try_into()
            .map_err(|_| mcp_internal("catalog exceeds audit count range"))?;
        Ok(AdmittedCatalog {
            denied,
            items: resources
                .into_iter()
                .zip(allowed)
                .map(|(mut resource, allowed)| {
                    resource.listed = allowed;
                    resource
                })
                .collect(),
        })
    }

    pub(super) async fn handle_list_resource_templates(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        let subject = self.authenticated(&context)?;
        let include_local =
            self.catalog_local(&context, &subject, HubDiscoverySurface::ResourceTemplates)?;
        let (mut templates, degradation, denied) = self
            .available_resource_templates(context, subject.clone())
            .await?;
        if include_local && self.client_allows_task_projection(&subject).await? {
            templates.push(
                ResourceTemplate::new(HUB_TASK_RESOURCE_TEMPLATE, "task status")
                    .with_title("Hub task status")
                    .with_description(
                        "Current status and terminal result for one authorized canonical task.",
                    )
                    .with_mime_type("application/json"),
            );
        }
        self.record_discovery(
            &subject,
            veoveo_hub_sdk::audit::DiscoveryKind::ResourceTemplates,
            templates
                .iter()
                .map(|template| template.uri_template.clone())
                .collect(),
            denied,
        )
        .await?;
        let page = super::catalog_pages::page(
            templates,
            request.as_ref(),
            super::execution_composition(&subject)?,
        )?;
        Ok(ListResourceTemplatesResult {
            resource_templates: page.items,
            next_cursor: page.next_cursor,
            result_type: Some(rmcp::model::ResultType::COMPLETE),
            ttl_ms: Some(veoveo_hub_sdk::PRIVATE_CATALOG_TTL_MS),
            cache_scope: Some(rmcp::model::CacheScope::Private),
            meta: degradation.into_meta(),
        })
    }

    async fn available_resource_templates(
        &self,
        context: RequestContext<RoleServer>,
        subject: crate::AuthenticatedSubject,
    ) -> Result<(Vec<ResourceTemplate>, HubDiscovery, u32), McpError> {
        let snapshot = self.catalog.snapshot();
        let catalog_generation = snapshot.generation();
        let authorization_fingerprint = super::discovery_authorization_fingerprint(&subject)?;
        let mut keys = Vec::new();
        let mut cached_at_start = std::collections::BTreeMap::new();
        for server in self.catalog_servers(
            &context,
            &subject,
            HubDiscoverySurface::ResourceTemplates,
            |_| true,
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
                return match Box::pin(hub.discover_resource_templates_for_server(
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
                        tracing::warn!(server = %server_slug, %error, "isolated upstream resource-template discovery failure");
                        Ok((vec![], HubDiscovery::new([HubDiscoveryFailure {
                            server: server_slug, surface: HubDiscoverySurface::ResourceTemplates,
                            code: veoveo_hub_sdk::hub::HubDiscoveryFailureCode::UpstreamUnavailable,
                        }]), 0))
                    }
                };
            }
            keys.push(key.clone());
            if self.discovery_watch_active(&key).await
                && let Some(items) = self.discovery.resource_templates(&key).await
            {
                cached_at_start.insert(key, items);
                continue;
            }
            let Some(fetch) = self
                .discovery
                .begin(HubDiscoverySurface::ResourceTemplates, key.clone())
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
                    hub.discover_resource_templates_for_server(
                        &catalog,
                        &server_slug,
                        &context,
                        &subject,
                    )
                    .await
                }
                .await;
                match result {
                    Ok(discovered) => {
                        hub.discovery
                            .finish_resource_templates(
                                fetch.with_denied(discovered.denied),
                                discovered.items,
                            )
                            .await;
                    }
                    Err(error) => {
                        hub.discovery
                            .finish_failure(HubDiscoverySurface::ResourceTemplates, fetch)
                            .await;
                        tracing::warn!(
                            server = %server_slug,
                            %error,
                            "isolated upstream resource-template discovery failure"
                        );
                    }
                }
            });
        }
        self.discovery
            .settle(HubDiscoverySurface::ResourceTemplates, &keys)
            .await;
        let mut templates = Vec::new();
        let mut failures = Vec::new();
        let mut denied = 0u32;
        for key in keys {
            let cached = match cached_at_start.remove(&key) {
                Some(items) => Some(items),
                None if self.discovery_watch_active(&key).await => {
                    self.discovery.resource_templates(&key).await
                }
                None => None,
            };
            if let Some(cached) = cached {
                denied = denied.saturating_add(cached.denied);
                for template in cached.items {
                    if !templates.iter().any(|listed: &ResourceTemplate| {
                        listed.uri_template == template.uri_template
                    }) {
                        templates.push(template);
                    }
                }
            } else {
                let code = self
                    .discovery
                    .missing_code(HubDiscoverySurface::ResourceTemplates, &key)
                    .await;
                failures.push(HubDiscoveryFailure {
                    server: key.server,
                    surface: HubDiscoverySurface::ResourceTemplates,
                    code,
                });
            }
        }
        Ok((templates, HubDiscovery::new(failures), denied))
    }

    async fn discover_resource_templates_for_server(
        &self,
        catalog: &crate::HubCatalog,
        server_slug: &veoveo_hub_sdk::ServerSlug,
        context: &RequestContext<RoleServer>,
        subject: &crate::AuthenticatedSubject,
    ) -> Result<AdmittedCatalog<ResourceTemplate>, McpError> {
        let manifest = catalog
            .server(server_slug)
            .ok_or_else(|| mcp_internal(format!("unknown profile server `{server_slug}`")))?;
        let upstream_templates = self
            .idempotent_upstream_request(
                server_slug,
                context.peer.clone(),
                subject,
                |upstream| async move { upstream.list_all_resource_templates().await },
            )
            .await
            .map_err(RequestError::into_protocol)?;
        let mut targets = Vec::with_capacity(upstream_templates.len());
        for template in &upstream_templates {
            // The server's declaration names its own templates.
            targets.push(resource_template_policy_target(
                server_slug.clone(),
                &template.uri_template,
            )?);
        }
        let allowed = self
            .allows_catalog_targets(context, HubAction::ResourcesTemplatesList, targets)
            .await?;
        let denied = allowed
            .iter()
            .filter(|allowed| !**allowed)
            .count()
            .try_into()
            .map_err(|_| mcp_internal("catalog exceeds audit count range"))?;
        let mut items: Vec<_> = upstream_templates
            .into_iter()
            .zip(allowed)
            .filter_map(|(template, allowed)| allowed.then_some(template))
            .collect();
        project_resource_templates(manifest, &mut items)?;
        Ok(AdmittedCatalog { denied, items })
    }

    pub(super) async fn read_task_status_resource(
        &self,
        task_id: &str,
        uri: &str,
        context: &RequestContext<RoleServer>,
    ) -> Result<ReadResourceResult, RequestError> {
        let subject = self.authenticated(context)?;
        if !self.client_allows_task_projection(&subject).await? {
            return Err(mcp_invalid_params(format!("resource URI is not exposed: {uri}")).into());
        }
        let route = self
            .authorize_canonical_task_for_subject(&subject, HubAction::TasksGet, task_id)
            .await?;
        let upstream = route
            .hub
            .upstream_with_tasks(&route.server, context.peer.clone(), &route.subject, true)
            .await?;
        let mut detailed = upstream
            .peer
            .get_task(rmcp::model::GetTaskParams::new(route.task_id))
            .await
            .map_err(RequestError::from)?
            .task;
        let catalog = route.hub.catalog.current();
        let manifest = catalog
            .server(&route.server)
            .ok_or_else(|| mcp_internal(format!("unknown task server `{}`", route.server)))?;
        project_detailed_task_resource_uris(manifest, &mut detailed)?;
        rewrite_detailed_task_id(&mut detailed, task_id);
        let status = HubTaskStatus::from_task(&detailed.task)
            .map_err(|error| mcp_internal(format!("failed to project task status: {error}")))?;
        let result = match detailed.payload {
            TaskPayload::Completed { result } => Some(serde_json::Value::Object(result)),
            _ => None,
        };
        let document = HubTaskStatusDocument {
            task: status,
            result,
        };
        let text = serde_json::to_string(&document)
            .map_err(|error| mcp_internal(format!("failed to encode task status: {error}")))?;
        Ok(ReadResourceResult::new(vec![
            ResourceContents::text(text, uri.to_owned()).with_mime_type("application/json"),
        ]))
    }
}

fn requests_source(resource: &rmcp::model::Resource) -> bool {
    resource
        .meta
        .as_ref()
        .is_some_and(|meta| meta.0.contains_key(veoveo_hub_sdk::publication::SOURCE))
}

fn bind_source(
    resource: &mut rmcp::model::Resource,
    source: Option<&veoveo_hub_sdk::publication::ServingSource>,
) -> bool {
    use veoveo_hub_sdk::publication::SOURCE;
    let Some(meta) = resource.meta.as_mut() else {
        return false;
    };
    if meta.0.remove(SOURCE) != Some(serde_json::Value::Bool(true)) {
        return false;
    }
    let Some(source) = source else { return false };
    meta.insert(SOURCE.into(), serde_json::json!(source));
    true
}
#[cfg(test)]
mod serving_tests {
    use super::*;
    use veoveo_hub_sdk::publication::{SOURCE, ServingSource};
    #[test]
    fn only_the_selected_readable_deployment_can_supply_provenance() {
        let source:ServingSource=serde_json::from_value(serde_json::json!({
            "repository":"a".repeat(32),"deployment":"019a5b30-0000-7000-8000-000000000001","server":"lab","branch":"dev","revision":"b".repeat(64)
        })).unwrap();
        let mut declaration = rmcp::model::Resource::new("lab://custom/foo", "declared");
        assert!(!requests_source(&declaration));
        let mut meta = rmcp::model::MetaObject::new();
        meta.insert(SOURCE.to_owned(), true.into());
        declaration.meta = Some(meta);
        assert!(requests_source(&declaration));
        assert!(!bind_source(&mut declaration.clone(), None));
        assert!(bind_source(&mut declaration, Some(&source)));
        assert_eq!(
            declaration.meta.as_ref().unwrap().0[SOURCE],
            serde_json::json!(source)
        );
        assert!(
            !bind_source(&mut declaration, Some(&source)),
            "refuse any upstream claim of serving identity"
        );
    }
}
