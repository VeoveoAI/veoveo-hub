//! Private, in-process catalog selection for the trusted browser host. The
//! ordinary MCP protocol cannot construct these request extensions.
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use rmcp::{
    ErrorData as McpError,
    service::{RequestContext, RoleServer},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384};
use tokio::sync::broadcast;
use veoveo_hub_sdk::{
    ServerSlug,
    hub::{HubDiscoverySurface as Surface, LinkName},
};
use veoveo_types::{PrincipalId, ResourceUri};

use super::{
    HubMcp,
    discovery::{DiscoveryCacheKey, DiscoveryChange},
};
use crate::{
    AuthenticatedSubject, control_plane::DiscoveryFailureMode, mcp_support::mcp_internal,
    registration::RegisteredServer,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum Target {
    Aggregate,
    Local,
    Provider {
        server: ServerSlug,
        link: Option<LinkName>,
    },
}

impl Target {
    fn provider(server: &RegisteredServer) -> Self {
        Self::Provider {
            server: server.slug.clone(),
            link: server.link().cloned(),
        }
    }

    fn includes(&self, server: &RegisteredServer) -> bool {
        match self {
            Self::Aggregate => true,
            Self::Local => false,
            Self::Provider { server: slug, link } => {
                slug == &server.slug && link.as_ref() == server.link()
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Job {
    pub target: Target,
    pub surface: Surface,
}

impl Job {
    pub fn method(&self) -> &'static str {
        match self.surface {
            Surface::Tools => "tools/list",
            Surface::Resources => "resources/list",
            Surface::ResourceTemplates => "resources/templates/list",
            Surface::Prompts => "prompts/list",
            Surface::Skills => "skills/list",
        }
    }

    pub fn items_key(&self) -> &'static str {
        match self.surface {
            Surface::Tools => "tools",
            Surface::Resources => "resources",
            Surface::ResourceTemplates => "resourceTemplates",
            Surface::Prompts => "prompts",
            Surface::Skills => "skills",
        }
    }

    pub fn identity_key(&self) -> &'static str {
        match self.surface {
            Surface::Tools | Surface::Prompts => "name",
            Surface::Resources | Surface::Skills => "uri",
            Surface::ResourceTemplates => "uriTemplate",
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct Capture(Arc<Mutex<Option<Plan>>>);
impl Capture {
    pub fn take(&self) -> Option<Plan> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

/// In-process result fact, never MCP wire metadata. A fresh direct list can
/// answer before its change watch is admitted, but has to be reconciled.
#[derive(Clone, Default)]
pub(crate) struct ReadState(Arc<AtomicBool>);
impl ReadState {
    pub fn provisional(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
    fn mark_provisional(&self) {
        self.0.store(true, Ordering::Release);
    }
}

#[derive(Clone)]
pub(crate) enum CatalogRequest {
    Plan(Capture),
    /// A browser check bound to a previously admitted, typed validator.
    Validate {
        epoch: String,
    },
    List {
        epoch: String,
        job: Job,
        state: ReadState,
    },
}

fn extension(context: &RequestContext<RoleServer>) -> Option<&CatalogRequest> {
    context
        .extensions
        .get::<axum::http::request::Parts>()?
        .extensions
        .get::<CatalogRequest>()
}

/// Watch lifecycle and completed reads have different implications for a
/// display renewing a watch. Explicit upstream list changes remain separate.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ProviderChange {
    Expired,
    Opened,
    Lost,
    Listed(Surface),
}

impl ProviderChange {
    fn affects(self, surface: Surface) -> bool {
        !matches!(self, Self::Listed(listed) if listed != surface)
    }
}

#[derive(Clone, Debug)]
pub(super) enum Invalidation {
    Key {
        key: DiscoveryCacheKey,
        reason: ProviderChange,
    },
    Server {
        server: ServerSlug,
        surface: Surface,
    },
}

pub(crate) struct Plan {
    pub epoch: String,
    pub jobs: Vec<Job>,
    pub generation: u64,
    pub contracts: Vec<ContractTarget>,
    principal: PrincipalId,
    fingerprint: [u8; 32],
    updates: broadcast::Receiver<DiscoveryChange>,
    invalidations: broadcast::Receiver<Invalidation>,
}

pub(crate) struct ContractTarget {
    pub target: Target,
    pub uri: ResourceUri,
    pub server: ServerSlug,
}
impl ContractTarget {
    pub fn matches(&self, job: &Job, uri: &str) -> bool {
        job.surface == Surface::Resources
            && self.uri.as_str() == uri
            && (job.target == Target::Aggregate || job.target == self.target)
    }
    pub fn owns_resource(&self, uri: &ResourceUri) -> bool {
        let (Ok(contract), Ok(resource)) = (self.uri.components(), uri.components()) else {
            return false;
        };
        if contract.scheme() != resource.scheme() {
            return false;
        }
        match &self.target {
            Target::Provider {
                link: Some(link), ..
            } => resource.authority() == link.as_str(),
            Target::Provider { link: None, .. } => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum Changed {
    All,
    Provider {
        server: ServerSlug,
        link: Option<LinkName>,
        reason: ProviderChange,
    },
    Server {
        server: ServerSlug,
        surface: Surface,
    },
}

impl Changed {
    pub fn affects(&self, job: &Job) -> bool {
        match (self, &job.target) {
            (Self::All, _) => true,
            (Self::Provider { reason, .. }, Target::Aggregate) => reason.affects(job.surface),
            (Self::Server { surface, .. }, Target::Aggregate) => *surface == job.surface,
            (
                Self::Provider {
                    server,
                    link,
                    reason,
                },
                Target::Provider {
                    server: selected,
                    link: selected_link,
                },
            ) => server == selected && link == selected_link && reason.affects(job.surface),
            (
                Self::Server { server, surface },
                Target::Provider {
                    server: selected, ..
                },
            ) => server == selected && *surface == job.surface,
            _ => false,
        }
    }
}

impl Plan {
    /// Details own a separate receiver. Reject an invalidation observed between
    /// their authorized selection and final response.
    pub fn invalidated(&mut self, jobs: &[&Job]) -> bool {
        loop {
            let changed = match self.invalidations.try_recv() {
                Ok(Invalidation::Key { key, reason })
                    if key.catalog_generation == self.generation
                        && key.principal == self.principal
                        && key.authorization_fingerprint == self.fingerprint =>
                {
                    Changed::Provider {
                        server: key.server,
                        link: key.link,
                        reason,
                    }
                }
                Ok(Invalidation::Server { server, surface }) => Changed::Server { server, surface },
                Ok(_) => continue,
                Err(broadcast::error::TryRecvError::Empty) => return false,
                Err(_) => return true,
            };
            if jobs.iter().any(|job| changed.affects(job)) {
                return true;
            }
        }
    }

    /// Wait for an affected discovery completion, list invalidation or watch
    /// transition without an upstream subscription handshake in the host.
    /// A reader which performs its own list request must not treat completion
    /// of that request as an instruction to fetch the same list again.
    pub async fn changed(&mut self, include_completions: bool) -> Changed {
        loop {
            tokio::select! {
                update = self.updates.recv(), if include_completions => match update {
                    Ok(change) if change.belongs_to(self.generation, &self.principal, &self.fingerprint) => {
                        return Changed::Provider {server: change.key.server, link: change.key.link, reason: ProviderChange::Listed(change.surface)};
                    }
                    Ok(_) => {}
                    Err(_) => return Changed::All,
                },
                update = self.invalidations.recv() => match update {
                    Ok(Invalidation::Key { key, reason }) if key.catalog_generation == self.generation && key.principal == self.principal
                        && key.authorization_fingerprint == self.fingerprint => {
                        return Changed::Provider {server: key.server, link: key.link, reason};
                    }
                    Ok(Invalidation::Server {server, surface}) => {
                        return Changed::Server {server, surface};
                    }
                    Ok(_) => {}
                    Err(_) => return Changed::All,
                },
            }
        }
    }
}

fn epoch(generation: u64, fingerprint: [u8; 32]) -> String {
    let mut digest = Sha384::new();
    digest.update(generation.to_be_bytes());
    digest.update(fingerprint);
    format!("sha384:{}", hex::encode(digest.finalize()))
}

const SURFACES: [Surface; 5] = [
    Surface::Tools,
    Surface::Resources,
    Surface::ResourceTemplates,
    Surface::Prompts,
    Surface::Skills,
];

impl HubMcp {
    pub(super) fn capture_catalog_plan(
        &self,
        context: &RequestContext<RoleServer>,
        subject: &AuthenticatedSubject,
    ) -> Result<(), McpError> {
        let Some(CatalogRequest::Plan(capture)) = extension(context) else {
            return Ok(());
        };
        let snapshot = self.catalog.snapshot();
        let fingerprint = super::discovery_authorization_fingerprint(subject)?;
        let isolate = snapshot
            .catalog()
            .profile(&self.profile_id)
            .is_some_and(|profile| profile.discovery_failure_mode == DiscoveryFailureMode::Isolate);
        let servers = self.reachable(subject, |_| true);
        let contracts = servers
            .iter()
            .filter_map(|server| {
                let native = format!("{}://contract", server.uri_scheme);
                let projected = crate::mcp_support::linked_uri(server, &native);
                Some(ContractTarget {
                    target: Target::provider(server),
                    uri: ResourceUri::new(projected.into_owned()).ok()?,
                    server: server.slug.clone(),
                })
            })
            .collect();
        let mut jobs = Vec::new();
        if isolate {
            // Round-robin surfaces across reachable runners, with shared prompts
            // and skills served by the same runner the ordinary routes select.
            for surface in SURFACES {
                for server in &servers {
                    let shared = server.runner.is_none()
                        || snapshot
                            .catalog()
                            .shared_runner(&subject.principal, &server.slug)
                            .is_some_and(|shared| shared.deployment == server.deployment);
                    let serves = match surface {
                        Surface::Tools => server.capabilities.tools,
                        Surface::Resources | Surface::ResourceTemplates => {
                            server.capabilities.resources
                        }
                        Surface::Prompts => shared && server.capabilities.prompts,
                        Surface::Skills => shared && server.capabilities.skills,
                    };
                    if serves {
                        jobs.push(Job {
                            target: Target::provider(server),
                            surface,
                        });
                    }
                }
            }
            for surface in [Surface::ResourceTemplates, Surface::Skills] {
                jobs.push(Job {
                    target: Target::Local,
                    surface,
                });
            }
        } else {
            jobs.extend(SURFACES.map(|surface| Job {
                target: Target::Aggregate,
                surface,
            }));
        }
        let plan = Plan {
            epoch: epoch(snapshot.generation(), fingerprint),
            jobs,
            generation: snapshot.generation(),
            contracts,
            principal: subject.actor.id.clone(),
            fingerprint,
            updates: self.discovery.subscribe(),
            invalidations: self.discovery.subscribe_catalog_invalidations(),
        };
        *capture
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(plan);
        Ok(())
    }

    /// A switch between listing and dispatch must not deliver source to a new
    /// deployment. Check the actual selected route as well as the descriptor.
    pub(super) fn admit_script_check(
        &self,
        context: &RequestContext<RoleServer>,
        subject: &AuthenticatedSubject,
        server: &RegisteredServer,
        tool: &veoveo_hub_sdk::LocalToolName,
    ) -> Result<(), McpError> {
        use veoveo_hub_sdk::registration::{Access, RouteAccess};
        let Some(CatalogRequest::Validate { epoch: expected }) = extension(context) else {
            return Ok(());
        };
        let snapshot = self.catalog.snapshot();
        let current = epoch(
            snapshot.generation(),
            super::discovery_authorization_fingerprint(subject)?,
        );
        let declaration = &server.authorization;
        let readable = match declaration.requirements.tools.get(tool) {
            Some(RouteAccess::Authenticated) => true,
            Some(RouteAccess::Permission(name)) => declaration
                .permissions
                .iter()
                .any(|p| p.permission == *name && p.access == Access::Read),
            None => false,
        };
        if !readable
            || *expected != current
            || self.live_catalog.snapshot().generation() != snapshot.generation()
        {
            return Err(mcp_internal("script validation unavailable"));
        }
        Ok(())
    }

    pub(super) fn catalog_target<'a>(
        &self,
        context: &'a RequestContext<RoleServer>,
        subject: &AuthenticatedSubject,
        surface: Surface,
    ) -> Result<Option<&'a Target>, McpError> {
        let Some(CatalogRequest::List {
            epoch: expected,
            job,
            ..
        }) = extension(context)
        else {
            return Ok(None);
        };
        let snapshot = self.catalog.snapshot();
        let current = epoch(
            snapshot.generation(),
            super::discovery_authorization_fingerprint(subject)?,
        );
        if *expected != current
            || job.surface != surface
            || self.live_catalog.snapshot().generation() != snapshot.generation()
        {
            return Err(mcp_internal("catalog selection changed"));
        }
        if !matches!(job.target, Target::Aggregate)
            && !snapshot
                .catalog()
                .profile(&self.profile_id)
                .is_some_and(|profile| {
                    profile.discovery_failure_mode == DiscoveryFailureMode::Isolate
                })
        {
            return Err(mcp_internal("catalog selection changed"));
        }
        Ok(Some(&job.target))
    }

    pub(super) fn catalog_servers(
        &self,
        context: &RequestContext<RoleServer>,
        subject: &AuthenticatedSubject,
        surface: Surface,
        serves: impl Fn(&crate::registration::ServerCapabilities) -> bool,
    ) -> Result<Vec<RegisteredServer>, McpError> {
        let target = self.catalog_target(context, subject, surface)?;
        Ok(self
            .reachable(subject, serves)
            .into_iter()
            .filter(|server| target.is_none_or(|target| target.includes(server)))
            .collect())
    }

    pub(super) fn catalog_local(
        &self,
        context: &RequestContext<RoleServer>,
        subject: &AuthenticatedSubject,
        surface: Surface,
    ) -> Result<bool, McpError> {
        Ok(!matches!(
            self.catalog_target(context, subject, surface)?,
            Some(Target::Provider { .. })
        ))
    }

    /// For the trusted host's isolated list only, an unobserved cache cannot
    /// authorize a descriptor. Fetch anew immediately while the existing
    /// shared watch opens. Its completion explicitly reconciles this result.
    pub(super) async fn provisional_catalog(
        &self,
        key: &DiscoveryCacheKey,
        context: &RequestContext<RoleServer>,
        subject: &AuthenticatedSubject,
    ) -> bool {
        let Some(CatalogRequest::List {
            job:
                Job {
                    target: Target::Provider { .. },
                    ..
                },
            state,
            ..
        }) = extension(context)
        else {
            return false;
        };
        if self.discovery_watch_active(key).await {
            return false;
        }
        state.mark_provisional();
        if !self.discovery_watches.begin_provisional(key).await {
            return true;
        }
        let hub = self.clone();
        let key = key.clone();
        let peer = context.peer.clone();
        let subject = subject.clone();
        let observation = crate::request_observation::RequestObservation::current();
        tokio::spawn(async move {
            let watch = async {
                let ready = hub
                    .ensure_discovery_watch(&key, peer, &subject)
                    .await
                    .is_ok();
                hub.discovery_watches.finish_provisional(&key, ready).await;
                if ready {
                    hub.discovery
                        .catalog_watch_changed(&key, ProviderChange::Opened);
                }
            };
            match observation {
                Some(observation) => observation.scope(watch).await,
                None => watch.await,
            }
        });
        true
    }
}
