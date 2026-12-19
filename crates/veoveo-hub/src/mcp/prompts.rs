use super::http_response::RequestError;
use crate::contract::HubAction;
use crate::control_plane::DiscoveryFailureMode;
use futures::{StreamExt, stream};
use rmcp::{
    model::{
        ErrorData as McpError, GetPromptRequestParams, GetPromptResult, ListPromptsResult,
        PaginatedRequestParams, Prompt,
    },
    service::{RequestContext, RoleServer},
};
use veoveo_hub_sdk::HubDiscoveryMetadata;
use veoveo_hub_sdk::hub::HubDiscoverySurface;
use veoveo_hub_sdk::{PromptName, ServerSlug};

use crate::{
    AuthenticatedSubject,
    mcp_support::{ensure_unique_prompts, mcp_internal, mcp_invalid_params},
};

use super::{
    HubMcp,
    discovery::{
        AdmittedCatalog, DiscoveryCacheKey, MAX_CONCURRENT_DISCOVERY, enforce_complete_discovery,
        isolate_discovery_failures,
    },
};

impl HubMcp {
    /// Lists prompts from every profile server that exposes them. A server that
    /// fails discovery is left out and named in the `ai.veoveo/hub` metadata, unless the
    /// profile requires complete discovery.
    pub(super) async fn handle_list_prompts(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        let subject = self.authenticated(&context)?;
        let snapshot = self.catalog.snapshot();
        let catalog_generation = snapshot.generation();
        let discovery_failure_mode = snapshot
            .catalog()
            .profile(&self.profile_id)
            .map(|profile| profile.discovery_failure_mode)
            .unwrap_or(DiscoveryFailureMode::FailClosed);
        // A linked server's prompts are one set, which the runner the caller reaches first
        // serves.
        let catalog = snapshot.catalog();
        let mut servers = Vec::<crate::registration::RegisteredServer>::new();
        for server in self.catalog_servers(
            &context,
            &subject,
            HubDiscoverySurface::Prompts,
            |capabilities| capabilities.prompts,
        )? {
            let serving = match server.runner {
                None => Some(server),
                Some(_) => catalog
                    .shared_runner(&subject.principal, &server.slug)
                    .filter(|shared| shared.deployment == server.deployment)
                    .cloned(),
            };
            servers.extend(serving);
        }
        let fingerprint = super::discovery_authorization_fingerprint(&subject)?;
        let results = stream::iter(servers.into_iter().map(|server| {
            let context = &context;
            let subject = &subject;
            let hub = self.at(&server);
            let server_slug = server.slug.clone();
            async move {
                let key = DiscoveryCacheKey {
                    catalog_generation,
                    principal: subject.actor.id.clone(),
                    authorization_fingerprint: fingerprint,
                    server: server_slug.clone(),
                    link: server.link().cloned(),
                };
                let result = hub
                    .server_prompts(key, &server_slug, context, subject)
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
        let (prompts, degradation, errors) =
            isolate_discovery_failures(HubDiscoverySurface::Prompts, results);
        for (server, error) in &errors {
            tracing::warn!(%server, %error, "isolated upstream prompt discovery failure");
        }
        enforce_complete_discovery(
            HubDiscoverySurface::Prompts,
            discovery_failure_mode,
            &errors,
        )?;
        ensure_unique_prompts(&prompts)?;
        self.record_discovery(
            &subject,
            veoveo_hub_sdk::audit::DiscoveryKind::Prompts,
            prompts.iter().map(|prompt| prompt.name.clone()).collect(),
            denied,
        )
        .await?;
        let page = super::catalog_pages::page(
            prompts,
            request.as_ref(),
            super::execution_composition(&subject)?,
        )?;
        Ok(ListPromptsResult {
            prompts: page.items,
            next_cursor: page.next_cursor,
            result_type: Some(rmcp::model::ResultType::COMPLETE),
            ttl_ms: Some(veoveo_hub_sdk::PRIVATE_CATALOG_TTL_MS),
            cache_scope: Some(rmcp::model::CacheScope::Private),
            meta: degradation.into_meta(),
        })
    }

    /// One server's admitted prompts, from the discovery cache when present.
    async fn server_prompts(
        &self,
        key: DiscoveryCacheKey,
        server_slug: &ServerSlug,
        context: &RequestContext<RoleServer>,
        subject: &AuthenticatedSubject,
    ) -> Result<AdmittedCatalog<Prompt>, McpError> {
        if self.provisional_catalog(&key, context, subject).await {
            return Box::pin(self.discover_prompts_for_server(server_slug, context, subject)).await;
        }
        self.ensure_discovery_watch(&key, context.peer.clone(), subject)
            .await?;
        if let Some(cached) = self.discovery.prompts(&key).await {
            return Ok(cached);
        }
        let fetch = self.discovery.start_prompts(key).await;
        let discovered = self
            .discover_prompts_for_server(server_slug, context, subject)
            .await;
        match discovered {
            Ok(catalog) => {
                self.discovery
                    .store_prompts(fetch, catalog.items.clone(), catalog.denied)
                    .await;
                Ok(catalog)
            }
            Err(error) => {
                if let Some(fetch) = fetch {
                    self.discovery
                        .finish_failure(HubDiscoverySurface::Prompts, fetch)
                        .await;
                }
                Err(error)
            }
        }
    }

    async fn discover_prompts_for_server(
        &self,
        server_slug: &ServerSlug,
        context: &RequestContext<RoleServer>,
        subject: &AuthenticatedSubject,
    ) -> Result<AdmittedCatalog<Prompt>, McpError> {
        let upstream = self
            .idempotent_upstream_request(
                server_slug,
                context.peer.clone(),
                subject,
                |upstream| async move { upstream.list_all_prompts().await },
            )
            .await
            .map_err(RequestError::into_protocol)?;
        let targets = upstream
            .iter()
            .map(|prompt| {
                Ok(crate::control_plane::PolicyTarget::Prompt {
                    server: server_slug.clone(),
                    prompt: PromptName::parse(prompt.name.clone())
                        .map_err(|_| mcp_internal("upstream exposed invalid prompt name"))?,
                })
            })
            .collect::<Result<Vec<_>, McpError>>()?;
        let allowed = self
            .allows_catalog_targets(context, HubAction::PromptsList, targets)
            .await?;
        let denied: u32 = allowed
            .iter()
            .filter(|allowed| !**allowed)
            .count()
            .try_into()
            .map_err(|_| mcp_internal("catalog exceeds audit count range"))?;
        let items = upstream
            .into_iter()
            .zip(allowed)
            .filter_map(|(prompt, allowed)| allowed.then_some(prompt))
            .collect();
        Ok(AdmittedCatalog { items, denied })
    }

    pub(super) async fn handle_get_prompt(
        &self,
        request: GetPromptRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResult, RequestError> {
        let caller = self.authenticated(&context)?;
        let routed = self.server_for_prompt(&caller, &request.name)?;
        let hub = self.at(&routed);
        let server = routed.slug;
        let prompt = PromptName::parse(request.name.clone())
            .map_err(|err| mcp_invalid_params(format!("invalid prompt name: {err}")))?;
        let subject = hub
            .authorize_prompt(&context, HubAction::PromptsGet, server.clone(), prompt)
            .await?;
        hub.idempotent_upstream_request(&server, context.peer.clone(), &subject, |upstream| {
            let request = request.clone();
            async move { upstream.get_prompt(request).await }
        })
        .await
    }
}
