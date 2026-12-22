//! Read-only metadata of the Hub's operational views. The HTTP boundary admits
//! the bound browser App and the scope before calling these projections.
mod access;
pub use access::{ActorAccess, ActorPermission, AssignedRole, RoleSource};

use std::{collections::BTreeMap, time::Duration};

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, NaiveDate, Utc};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use veoveo_audit_contract::{AuditRequestId, AuditTraceId};
use veoveo_hub_sdk::{
    CanonicalTaskId, DeploymentId, HubProfileId, OAuthClientId, Principal, PrincipalKind,
};
use veoveo_store::{deterministic_principal_id, deterministic_tenant_id};
use veoveo_types::{PrincipalId, ServerSlug, Sha256Digest, TenantId};
use veoveo_usage_contract::{Amount, Currency, Money, UsagePhase};

use crate::{
    AuthenticatedSubject, HubCatalog, HubState,
    contract::{DailyUsageRow, UsageScope},
    control_plane::OAuthGrantType,
    data_environment::{self, DatabaseName},
    usage::{DailyUsagePosition, DailyUsageQuery},
};

pub const MAX_ACTORS_PAGE: u16 = 100;
pub const MAX_TASKS_PAGE: u16 = 50;
const SOURCE_DEADLINE: Duration = Duration::from_secs(2);
const SOURCE_PAGE_DEADLINE: Duration = Duration::from_secs(8);

/// A verified browser actor. HTTP admission establishes whether its tenant
/// scope may be used; each query still confines its own rows and labels.
#[derive(Clone)]
pub struct ReadScope {
    pub tenant: TenantId,
    pub profile: HubProfileId,
    pub scope: UsageScope,
    pub actor: Principal,
    pub client: OAuthClientId,
    display_name: String,
}

impl ReadScope {
    pub fn new(
        subject: &AuthenticatedSubject,
        profile: HubProfileId,
        scope: UsageScope,
    ) -> Result<Self> {
        let tenant = subject
            .actor
            .tenant
            .clone()
            .context("the actor has no tenant")?;
        Ok(Self {
            tenant,
            profile,
            scope,
            actor: subject.actor.clone(),
            client: subject.access_token.oauth_client_id.clone(),
            display_name: subject
                .principal_display_name
                .as_ref()
                .map(|name| name.as_str().to_owned())
                .unwrap_or_else(|| subject.actor.id.to_string()),
        })
    }

    pub fn principal(&self, filter: Option<&PrincipalId>) -> Result<Option<PrincipalId>> {
        match self.scope {
            UsageScope::Own => {
                ensure!(
                    filter.is_none_or(|principal| principal == &self.actor.id),
                    "own scope names another actor"
                );
                Ok(Some(self.actor.id.clone()))
            }
            UsageScope::Tenant => Ok(filter.cloned()),
        }
    }

    fn owner(&self) -> Option<&str> {
        (self.scope == UsageScope::Own).then(|| self.actor.id.as_str())
    }

    fn tenant_uuid(&self) -> Result<uuid::Uuid> {
        Ok(deterministic_tenant_id(self.tenant.as_str())?.as_uuid())
    }

    fn principal_uuid(&self, principal: Option<&str>) -> Result<Option<uuid::Uuid>> {
        principal
            .map(|principal| {
                Ok(deterministic_principal_id(self.tenant.as_str(), principal)?.as_uuid())
            })
            .transpose()
    }

    fn labels(&self) -> Vec<String> {
        self.actor
            .data_labels
            .iter()
            .map(ToString::to_string)
            .collect()
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Actor {
    pub principal: PrincipalId,
    pub kind: PrincipalKind,
    pub display_name: String,
    pub signed_in: bool,
    pub recorded: bool,
    pub configured: bool,
    pub access: ActorAccess,
    /// These appear only on a detail read. Each source is separate evidence.
    pub clients: Vec<ActorClient>,
    pub deployments: Vec<Participation>,
    pub participation_truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActorClient {
    pub client: OAuthClientId,
    pub configured: bool,
    pub sign_in: bool,
    pub current: bool,
    pub observed: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Participation {
    pub server: ServerSlug,
    pub deployment: DeploymentId,
    pub owner: bool,
    pub initiator: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerPosition {
    pub server: ServerSlug,
    pub deployment: DeploymentId,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerParticipant {
    pub server: ServerSlug,
    pub deployment: DeploymentId,
    pub tasks: u64,
}

#[derive(Debug, Clone)]
struct ConfiguredActor {
    principal: PrincipalId,
    client: OAuthClientId,
    display_name: String,
}

fn configured_actors(catalog: &HubCatalog, read: &ReadScope) -> Result<Vec<ConfiguredActor>> {
    let Some(profile) = catalog.profile(&read.profile) else {
        return Ok(Vec::new());
    };
    let Some(issuer) = catalog.authorization_server(&profile.authorization_server) else {
        return Ok(Vec::new());
    };
    catalog
        .control_plane()
        .oauth_clients
        .iter()
        .filter(|client| {
            client.tenant.as_ref() == Some(&read.tenant)
                && client.authorization_server == profile.authorization_server
                && client
                    .allowed_resources
                    .contains(&profile.protected_resource)
                && client
                    .grant_types
                    .contains(&OAuthGrantType::ClientCredentials)
        })
        .map(|client| {
            let principal = crate::issuance::client_credentials_principal(
                issuer,
                &client.id,
                &read.tenant,
                &client.allowed_scopes,
            )?;
            Ok(ConfiguredActor {
                principal: principal.id,
                client: client.id.clone(),
                display_name: client
                    .display_name
                    .clone()
                    .unwrap_or_else(|| client.id.to_string()),
            })
        })
        .collect()
}

fn actor_client(
    clients: &mut BTreeMap<OAuthClientId, ActorClient>,
    client: OAuthClientId,
) -> &mut ActorClient {
    clients.entry(client.clone()).or_insert(ActorClient {
        client,
        configured: false,
        sign_in: false,
        current: false,
        observed: false,
    })
}

fn principal_kind(value: &str) -> Result<PrincipalKind> {
    match value {
        "user" => Ok(PrincipalKind::User),
        "service" => Ok(PrincipalKind::Service),
        _ => anyhow::bail!("stored principal kind is invalid"),
    }
}

fn kind_key(kind: PrincipalKind) -> &'static str {
    match kind {
        PrincipalKind::User => "user",
        PrincipalKind::Service => "service",
    }
}

/// Reduces the bounded, reported OpenCode session identifier to tenant-, actor-
/// and client-scoped attribution. This metadata conveys no authority.
pub(crate) fn reported_session(
    subject: &AuthenticatedSubject,
    value: &str,
) -> Option<veoveo_types::Sha256Digest> {
    let suffix = value.strip_prefix("ses_")?;
    if suffix.is_empty()
        || value.len() > 128
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    let mut digest = Sha256::new();
    for part in [
        "veoveo-opencode-session-v1",
        subject.authority.tenant.as_str(),
        subject.actor.id.as_str(),
        subject.access_token.oauth_client_id.as_str(),
        value,
    ] {
        digest.update(part.as_bytes());
        digest.update([0]);
    }
    Some(veoveo_types::Sha256Digest::from_bytes(
        digest.finalize().into(),
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TaskPosition {
    pub created_at: DateTime<Utc>,
    pub id: CanonicalTaskId,
}

#[derive(Debug, Clone, Default)]
pub struct TaskFilter {
    pub principal: Option<PrincipalId>,
    pub task: Option<CanonicalTaskId>,
    pub server: Option<ServerSlug>,
    pub parent: Option<CanonicalTaskId>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub trace: Option<AuditTraceId>,
    pub session: Option<Sha256Digest>,
    pub after: Option<TaskPosition>,
}

#[derive(Debug)]
struct Route {
    task: CanonicalTaskId,
    owner: PrincipalId,
    owner_kind: PrincipalKind,
    owner_issuer: String,
    owner_subject: String,
    initiator: Option<PrincipalId>,
    mode: InvocationMode,
    server: ServerSlug,
    deployment: DeploymentId,
    source_task_id: Option<uuid::Uuid>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    database: Option<DatabaseName>,
    installed: bool,
    data_labels: Vec<String>,
    parent: Option<CanonicalTaskId>,
    client: Option<OAuthClientId>,
    request_id: Option<AuditRequestId>,
    trace_id: Option<AuditTraceId>,
    reported_session: Option<Sha256Digest>,
    route_retained: bool,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InvocationMode {
    Direct,
    Delegated,
    Automated,
}
impl InvocationMode {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "direct" => Ok(Self::Direct),
            "delegated" => Ok(Self::Delegated),
            "automated" => Ok(Self::Automated),
            _ => anyhow::bail!("stored invocation mode is invalid"),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Environment {
    Installation,
    Isolated,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Queued,
    Running,
    Waiting,
    Succeeded,
    Failed,
    CancelRequested,
    Cancelled,
}
impl TaskState {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "waiting" => Ok(Self::Waiting),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "cancel_requested" => Ok(Self::CancelRequested),
            "cancelled" => Ok(Self::Cancelled),
            _ => anyhow::bail!("stored Task status is invalid"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskDetails {
    pub task_type: String,
    pub status: TaskState,
    pub progress: f64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskCost {
    pub phase: UsagePhase,
    pub money: Money,
    pub records: u64,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DetailAvailability {
    Available,
    OpaqueSource,
    UnknownEnvironment,
    Missing,
    Unavailable,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservedTask {
    pub task: CanonicalTaskId,
    pub owner: PrincipalId,
    pub owner_kind: PrincipalKind,
    pub initiator: Option<PrincipalId>,
    pub invocation_mode: InvocationMode,
    pub profile: HubProfileId,
    pub server: ServerSlug,
    pub deployment: DeploymentId,
    pub parent: Option<CanonicalTaskId>,
    pub routed_at: DateTime<Utc>,
    pub route_expires_at: DateTime<Utc>,
    pub environment: Environment,
    pub availability: DetailAvailability,
    pub details: Option<TaskDetails>,
    pub cost_available: bool,
    pub cost: Vec<TaskCost>,
    pub client: Option<OAuthClientId>,
    pub request_id: Option<AuditRequestId>,
    pub trace_id: Option<AuditTraceId>,
    pub reported_session: Option<Sha256Digest>,
    pub route_retained: bool,
}

impl HubState {
    /// One bounded keyset page of known identities. Details expose only proven
    /// clients, deployment participation and selected permission declarations.
    pub async fn observed_actors(
        &self,
        catalog: &HubCatalog,
        read: &ReadScope,
        filter: Option<&PrincipalId>,
        after: Option<&PrincipalId>,
        search: Option<&str>,
        limit: u16,
    ) -> Result<(Vec<Actor>, Option<PrincipalId>)> {
        let principal = read.principal(filter)?;
        let configured = configured_actors(catalog, read)?;
        let ids = configured
            .iter()
            .map(|entry| entry.principal.to_string())
            .collect::<Vec<_>>();
        let names = configured
            .iter()
            .map(|entry| entry.display_name.clone())
            .collect::<Vec<_>>();
        let limit = limit.clamp(1, MAX_ACTORS_PAGE);
        let pool = self.platform_store().pool();
        let rows = sqlx::query_file!(
            "src/observability/actors.sql",
            read.tenant.as_str(),
            principal.as_ref().map(PrincipalId::as_str),
            after.map(PrincipalId::as_str),
            i64::from(limit) + 1,
            &ids,
            &names,
            read.actor.id.as_str(),
            kind_key(read.actor.kind),
            &read.display_name,
            search,
            read.tenant_uuid()?,
        )
        .fetch_all(pool)
        .await
        .context("read known actors")?;
        let mut page = rows
            .into_iter()
            .map(|row| {
                let principal = PrincipalId::parse(row.principal)?;
                let kind = principal_kind(&row.kind)?;
                Ok(Actor {
                    access: ActorAccess::summary(catalog, read, &principal, kind),
                    principal,
                    kind,
                    display_name: row.display_name,
                    signed_in: row.signed_in,
                    recorded: row.recorded,
                    configured: row.configured,
                    clients: Vec::new(),
                    deployments: Vec::new(),
                    participation_truncated: false,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let more = page.len() > usize::from(limit);
        page.truncate(usize::from(limit));
        let next = more
            .then(|| page.last().map(|actor| actor.principal.clone()))
            .flatten();
        if let Some(principal) = principal.as_ref()
            && let Some(actor) = page.iter_mut().find(|actor| &actor.principal == principal)
        {
            let routed = crate::execution::routed_for(self, catalog, Some(principal)).await?;
            actor.access.details(catalog, read, principal, &routed);
            let mut clients = BTreeMap::<OAuthClientId, ActorClient>::new();
            // Use separate entry operations to keep each source explicit.
            for entry in configured
                .into_iter()
                .filter(|entry| &entry.principal == principal)
            {
                actor_client(&mut clients, entry.client).configured = true;
            }
            let profile = catalog
                .profile(&read.profile)
                .context("the operational profile no longer exists")?;
            let sign_ins = sqlx::query_file_scalar!(
                "src/observability/actor_clients.sql",
                read.tenant.as_str(),
                principal.as_str(),
                profile.protected_resource.as_str(),
                profile.authorization_server.as_str()
            )
            .fetch_all(pool)
            .await
            .context("read actor clients")?;
            actor.participation_truncated = sign_ins.len() > 100;
            for client in sign_ins.into_iter().take(100) {
                actor_client(&mut clients, OAuthClientId::parse(client)?).sign_in = true;
            }
            if principal == &read.actor.id {
                actor_client(&mut clients, read.client.clone()).current = true;
            }
            let (routes, remaining) = self
                .observed_routes(
                    read,
                    &TaskFilter {
                        principal: Some(principal.clone()),
                        ..Default::default()
                    },
                    MAX_TASKS_PAGE,
                )
                .await?;
            actor.participation_truncated |= remaining > routes.len() as u64;
            let mut deployments = BTreeMap::<(ServerSlug, DeploymentId), Participation>::new();
            for route in routes {
                if &route.owner == principal
                    && let Some(client) = route.client
                {
                    actor_client(&mut clients, client).observed = true;
                }
                let key = (route.server.clone(), route.deployment);
                let entry = deployments.entry(key).or_insert(Participation {
                    server: route.server,
                    deployment: route.deployment,
                    owner: false,
                    initiator: false,
                });
                entry.owner |= &route.owner == principal;
                entry.initiator |= route.initiator.as_ref() == Some(principal);
            }
            actor.clients = clients.into_values().collect();
            actor.deployments = deployments.into_values().collect();
        }
        Ok((page, next))
    }

    /// Distinct execution deployments whose observations are admitted in this scope.
    pub async fn observed_servers(
        &self,
        read: &ReadScope,
        server: Option<&ServerSlug>,
        search: Option<&str>,
        after: Option<&ServerPosition>,
        limit: u16,
    ) -> Result<(Vec<ServerParticipant>, Option<ServerPosition>)> {
        let labels = read.labels();
        let rows = sqlx::query_file!(
            "src/observability/servers.sql",
            read.tenant_uuid()?,
            read.profile.as_str(),
            read.owner(),
            kind_key(read.actor.kind),
            read.actor.issuer.as_str(),
            read.actor.subject.as_str(),
            &labels,
            server.map(ServerSlug::as_str),
            search,
            after.map(|a| a.server.as_str()),
            after.map(|a| a.deployment.as_uuid()),
            i64::from(limit) + 1,
            read.principal_uuid(read.owner())?,
        )
        .fetch_all(self.platform_store().pool())
        .await
        .context("read execution participants")?;
        let mut page = rows
            .into_iter()
            .map(|row| {
                Ok(ServerParticipant {
                    server: ServerSlug::parse(row.server)?,
                    deployment: DeploymentId::parse(row.deployment.to_string())?,
                    tasks: u64::try_from(row.tasks)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let more = page.len() > usize::from(limit);
        page.truncate(usize::from(limit));
        let next = more
            .then(|| {
                page.last().map(|row| ServerPosition {
                    server: row.server.clone(),
                    deployment: row.deployment,
                })
            })
            .flatten();
        Ok((page, next))
    }

    async fn observed_routes(
        &self,
        read: &ReadScope,
        filter: &TaskFilter,
        limit: u16,
    ) -> Result<(Vec<Route>, u64)> {
        read.principal(filter.principal.as_ref())?;
        ensure!(
            filter.session.is_none() || read.scope == UsageScope::Own,
            "session filter requires own scope"
        );
        let labels = read.labels();
        let after = filter.after.as_ref();
        let limit = limit.clamp(1, MAX_TASKS_PAGE);
        let rows = sqlx::query_file!(
            "src/observability/routes.sql",
            read.tenant_uuid()?,
            read.profile.as_str(),
            read.owner(),
            kind_key(read.actor.kind),
            read.actor.issuer.as_str(),
            read.actor.subject.as_str(),
            filter.principal.as_ref().map(PrincipalId::as_str),
            filter.task.as_ref().map(CanonicalTaskId::as_str),
            filter.server.as_ref().map(ServerSlug::as_str),
            &labels,
            after.map(|after| after.created_at),
            after.map(|after| after.id.as_str()),
            i64::from(limit),
            filter.parent.as_ref().map(CanonicalTaskId::as_str),
            filter.from,
            filter.to,
            filter.trace.as_ref().map(AuditTraceId::as_str),
            filter.session.as_ref().map(Sha256Digest::as_str),
            read.client.as_str(),
            read.principal_uuid(read.owner())?,
            read.principal_uuid(filter.principal.as_ref().map(PrincipalId::as_str))?,
        )
        .fetch_all(self.platform_store().pool())
        .await
        .context("read retained Task observations")?;
        let remaining = rows
            .first()
            .map(|row| u64::try_from(row.remaining_count))
            .transpose()?
            .unwrap_or(0);
        let routes = rows
            .into_iter()
            .map(|row| {
                Ok(Route {
                    task: CanonicalTaskId::parse(row.id)?,
                    owner: PrincipalId::parse(row.owner)?,
                    owner_kind: principal_kind(&row.owner_kind)?,
                    owner_issuer: row.owner_issuer,
                    owner_subject: row.owner_subject,
                    initiator: row.initiator.map(PrincipalId::parse).transpose()?,
                    mode: InvocationMode::parse(&row.invocation_mode)?,
                    server: ServerSlug::parse(row.server)?,
                    deployment: DeploymentId::parse(row.deployment.to_string())?,
                    source_task_id: row.source_task_id,
                    created_at: row.created_at,
                    expires_at: row.expires_at,
                    database: row.database.map(DatabaseName::parse).transpose()?,
                    installed: row.installed,
                    data_labels: row.data_labels,
                    parent: row.parent.map(CanonicalTaskId::parse).transpose()?,
                    client: row.client.map(OAuthClientId::parse).transpose()?,
                    request_id: row.request_id.map(AuditRequestId::parse).transpose()?,
                    trace_id: row.trace_id.map(AuditTraceId::parse).transpose()?,
                    reported_session: row.reported_session.map(Sha256Digest::parse).transpose()?,
                    route_retained: row.route_retained,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((routes, remaining))
    }

    /// The route is the metadata boundary. Read its exact durable source using a
    /// bounded direct data-store projection; never invoke or reroute a Task.
    pub async fn observed_tasks(
        &self,
        catalog: &HubCatalog,
        read: &ReadScope,
        filter: &TaskFilter,
        limit: u16,
    ) -> Result<(Vec<ObservedTask>, u64, Option<TaskPosition>)> {
        let (routes, remaining) = tokio::time::timeout(
            Duration::from_secs(5),
            self.observed_routes(read, filter, limit),
        )
        .await??;
        let deadline = tokio::time::Instant::now() + SOURCE_PAGE_DEADLINE;
        let next = (remaining > routes.len() as u64)
            .then(|| {
                routes.last().map(|route| TaskPosition {
                    created_at: route.created_at,
                    id: route.task.clone(),
                })
            })
            .flatten();
        let rows = futures::stream::iter(
            routes
                .into_iter()
                .map(|route| self.observed_task(catalog, read, route, deadline)),
        )
        .buffered(4)
        .collect::<Vec<_>>()
        .await;
        Ok((rows, remaining, next))
    }

    async fn observed_task(
        &self,
        catalog: &HubCatalog,
        read: &ReadScope,
        route: Route,
        deadline: tokio::time::Instant,
    ) -> ObservedTask {
        let platform = self.platform_store();
        let environment = match &route.database {
            Some(database) if data_environment::is_installation(platform, database) => {
                Environment::Installation
            }
            Some(_) => Environment::Isolated,
            None if route.installed
                || catalog
                    .registrations()
                    .deployment(&route.deployment)
                    .is_some_and(|server| {
                        server.slug == route.server
                            && server.branch.is_none()
                            && server.runner.is_none()
                    }) =>
            {
                Environment::Installation
            }
            None => Environment::Unknown,
        };
        let source = route.source_task_id;
        let mut result = ObservedTask {
            task: route.task.clone(),
            owner: route.owner.clone(),
            owner_kind: route.owner_kind,
            initiator: route.initiator.clone(),
            invocation_mode: route.mode,
            profile: read.profile.clone(),
            server: route.server.clone(),
            deployment: route.deployment,
            parent: route.parent.clone(),
            routed_at: route.created_at,
            route_expires_at: route.expires_at,
            environment,
            availability: DetailAvailability::OpaqueSource,
            details: None,
            cost_available: false,
            cost: Vec::new(),
            client: route.client.clone(),
            request_id: route.request_id,
            trace_id: route.trace_id.clone(),
            reported_session: (read.scope == UsageScope::Own
                && route.client.as_ref() == Some(&read.client))
            .then(|| route.reported_session.clone())
            .flatten(),
            route_retained: route.route_retained,
        };
        let Some(source) = source else { return result };
        let read_source = async {
            match environment {
                Environment::Unknown => Ok(None),
                Environment::Installation => {
                    read_source_task(platform.pool(), read, &route, source).await
                }
                Environment::Isolated => {
                    let database = route
                        .database
                        .as_ref()
                        .context("isolated database is absent")?;
                    let store = data_environment::connect(platform, database).await?;
                    let answer = read_source_task(store.pool(), read, &route, source).await;
                    store.pool().close().await;
                    answer
                }
            }
        };
        if matches!(environment, Environment::Unknown) {
            result.availability = DetailAvailability::UnknownEnvironment;
            return result;
        }
        let time_left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if time_left.is_zero() {
            result.availability = DetailAvailability::Unavailable;
            return result;
        }
        match tokio::time::timeout(SOURCE_DEADLINE.min(time_left), read_source).await {
            Ok(Ok(Some((details, cost)))) => {
                result.availability = DetailAvailability::Available;
                result.details = Some(details);
                if let Some(cost) = cost {
                    result.cost_available = true;
                    result.cost = cost;
                }
            }
            Ok(Ok(None)) => result.availability = DetailAvailability::Missing,
            _ => result.availability = DetailAvailability::Unavailable,
        }
        result
    }

    pub async fn observed_usage(
        &self,
        read: &ReadScope,
        principal: Option<&PrincipalId>,
        from: NaiveDate,
        to: NaiveDate,
        after: Option<DailyUsagePosition>,
        limit: u16,
    ) -> Result<(Vec<DailyUsageRow>, Option<DailyUsagePosition>)> {
        self.daily_usage(&DailyUsageQuery {
            tenant: read.tenant.clone(),
            principal: read.principal(principal)?,
            from,
            to,
            after,
            limit,
        })
        .await
    }
}

async fn read_source_task(
    pool: &sqlx::PgPool,
    read: &ReadScope,
    route: &Route,
    source: uuid::Uuid,
) -> Result<Option<(TaskDetails, Option<Vec<TaskCost>>)>> {
    let labels = read.labels();
    let Some(row) = sqlx::query_file!(
        "src/observability/task.sql",
        source,
        route.deployment.as_uuid(),
        route.server.as_str(),
        read.tenant.as_str(),
        route.owner.as_str(),
        read.profile.as_str(),
        kind_key(route.owner_kind),
        &route.owner_issuer,
        &route.owner_subject,
        &labels,
        &route.data_labels
    )
    .fetch_optional(pool)
    .await
    .context("read Task metadata")?
    else {
        return Ok(None);
    };
    let details = TaskDetails {
        task_type: row.task_type,
        status: TaskState::parse(&row.status)?,
        progress: row.progress,
        created_at: row.created_at,
        updated_at: row.updated_at,
        started_at: row.started_at,
        completed_at: row.completed_at,
    };
    let cost = async {
        let rows = sqlx::query_file!(
            "src/observability/task_cost.sql",
            source,
            route.server.as_str(),
            read.tenant.as_str(),
            route.owner.as_str()
        )
        .fetch_all(pool)
        .await
        .context("read Task cost")?;
        ensure!(rows.len() <= 100, "Task cost has too many groups");
        rows.into_iter()
            .map(|row| {
                Ok(TaskCost {
                    phase: row.phase.parse()?,
                    money: Money {
                        amount: Amount::parse(row.amount)?,
                        currency: Currency::parse(row.currency)?,
                    },
                    records: u64::try_from(row.records)?,
                })
            })
            .collect::<Result<Vec<_>>>()
    }
    .await
    .ok();
    Ok(Some((details, cost)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::task_routes::tests::{database, draft};

    #[test]
    fn reported_session_is_optional_bounded_and_bound_to_client() {
        let subject = crate::mcp::task_ownership_tests::subject();
        for malformed in [
            "",
            "ses_",
            "ses_bad/path",
            "another-id",
            &format!("ses_{}", "x".repeat(128)),
        ] {
            assert!(reported_session(&subject, malformed).is_none());
        }
        let digest = reported_session(&subject, "ses_fixture").unwrap();
        let mut another = subject.clone();
        another.access_token.oauth_client_id = OAuthClientId::parse("other-client").unwrap();
        assert_ne!(reported_session(&another, "ses_fixture").unwrap(), digest);
        assert_eq!(reported_session(&subject, "ses_fixture"), Some(digest));
    }

    #[tokio::test]
    async fn retained_metadata_filters_owner_profile_tenant_and_current_labels() {
        let db = database().await;
        let state = HubState::new(db.a.clone());
        let (task, _) = state.create_task_route(draft()).await.unwrap();
        let subject = crate::mcp::task_ownership_tests::subject();
        let profile = HubProfileId::parse("admin").unwrap();
        let mut own = ReadScope::new(&subject, profile, UsageScope::Own).unwrap();
        let filter = TaskFilter::default();
        let (routes, count) = state.observed_routes(&own, &filter, 20).await.unwrap();
        assert_eq!(count, 1);
        assert_eq!(routes[0].task, task);
        assert_eq!(routes[0].owner, subject.actor.id);
        own.actor.data_labels.clear();
        assert!(
            state
                .observed_routes(&own, &filter, 20)
                .await
                .unwrap()
                .0
                .is_empty()
        );
        own.scope = UsageScope::Tenant;
        assert!(
            state
                .observed_routes(&own, &filter, 20)
                .await
                .unwrap()
                .0
                .is_empty()
        );
        own.actor.data_labels = subject.actor.data_labels.clone();
        own.profile = HubProfileId::parse("different").unwrap();
        assert!(
            state
                .observed_routes(&own, &filter, 20)
                .await
                .unwrap()
                .0
                .is_empty()
        );
        own.profile = HubProfileId::parse("admin").unwrap();
        own.tenant = TenantId::parse("foreign").unwrap();
        assert!(
            state
                .observed_routes(&own, &filter, 20)
                .await
                .unwrap()
                .0
                .is_empty()
        );
        own.tenant = subject.actor.tenant.clone().unwrap();
        own.scope = UsageScope::Own;
        own.actor.id = PrincipalId::parse("other-owner").unwrap();
        assert!(
            state
                .observed_routes(&own, &filter, 20)
                .await
                .unwrap()
                .0
                .is_empty()
        );
    }

    #[tokio::test]
    async fn observed_ancestry_survives_routes_and_source_metadata_is_exact() {
        use crate::state::TaskAttribution;
        use std::sync::Arc;
        use veoveo_task::{CreateTask, RecoveryClass, TaskOwner, TaskRuntime};
        let db = database().await;
        let state = HubState::new(db.a.clone());
        let subject = crate::mcp::task_ownership_tests::subject();
        let read = ReadScope::new(
            &subject,
            HubProfileId::parse("admin").unwrap(),
            UsageScope::Own,
        )
        .unwrap();
        let mut parent = draft();
        parent.server = ServerSlug::parse("another-server").unwrap();
        parent.deployment = DeploymentId::parse("019a5b30-0000-7000-8000-000000000002").unwrap();
        parent.source_task_id = "fixture-parent".into();
        let (parent_id, _) = state.create_task_route(parent.clone()).await.unwrap();
        let mut child = draft();
        let source = veoveo_types::TaskId::new();
        child.source_task_id = source.to_string();
        child.parent = Some(veoveo_hub_sdk::DelegatingTask {
            server: parent.server,
            deployment: parent.deployment,
            task: veoveo_hub_sdk::OpaqueTaskId::parse(parent.source_task_id).unwrap(),
        });
        child.observation = TaskAttribution {
            installed: true,
            client: Some(subject.access_token.oauth_client_id.clone()),
            request_id: Some(subject.audit.id),
            trace_id: Some(subject.audit.trace_id.clone()),
            reported_session: Some(Sha256Digest::from_bytes([2; 32])),
        };
        let instance = Arc::new(
            veoveo_store::Instance::start(&db.a, &child.server)
                .await
                .unwrap(),
        );
        let runtime = TaskRuntime::new(
            db.a.clone(),
            child.server.clone(),
            child.deployment,
            instance,
        );
        runtime
            .create(CreateTask {
                task_id: source,
                owner: TaskOwner {
                    principal_key: subject.actor.id.clone(),
                    principal_kind: veoveo_store::PrincipalKind::User,
                    issuer: subject.actor.issuer.clone(),
                    subject: subject.actor.subject.clone(),
                    surface: "admin".parse().unwrap(),
                    tenant_key: Some(read.tenant.clone()),
                    data_labels: subject.actor.data_labels.clone(),
                    authority: subject.authority.clone(),
                },
                server: child.server.clone(),
                task_type: veoveo_types::TaskTypeName::from_static("fixture.run"),
                request: serde_json::json!({"privateInput":"fixture-only-secret-body"}),
                recovery_class: RecoveryClass::Resume,
                idempotency_key: None,
                ttl_ms: None,
                poll_interval_ms: None,
                retention_pins: Default::default(),
            })
            .await
            .unwrap();
        let (child_id, _) = state.create_task_route(child).await.unwrap();
        // A count remains exact even though the page seeks only its first row.
        // Successive cursor positions exclude earlier rows, with no duplicates.
        let (first, count) = state
            .observed_routes(&read, &TaskFilter::default(), 1)
            .await
            .unwrap();
        assert_eq!((first.len(), count), (1, 2));
        let position = |row: &Route| TaskPosition {
            created_at: row.created_at,
            id: row.task.clone(),
        };
        let (second, count) = state
            .observed_routes(
                &read,
                &TaskFilter {
                    after: Some(position(&first[0])),
                    ..Default::default()
                },
                1,
            )
            .await
            .unwrap();
        assert_eq!((second.len(), count), (1, 1));
        assert_ne!(first[0].task, second[0].task);
        let (end, count) = state
            .observed_routes(
                &read,
                &TaskFilter {
                    after: Some(position(&second[0])),
                    ..Default::default()
                },
                1,
            )
            .await
            .unwrap();
        assert_eq!((end.len(), count), (0, 0));

        let filter = TaskFilter {
            parent: Some(parent_id.clone()),
            trace: Some(subject.audit.trace_id.clone()),
            ..Default::default()
        };
        let (rows, count) = state.observed_routes(&read, &filter, 1).await.unwrap();
        assert_eq!(count, 1);
        let mut route = rows.into_iter().next().unwrap();
        assert_eq!(route.task, child_id);
        assert_eq!(route.parent, Some(parent_id.clone()));
        assert_eq!(
            route.client.as_ref(),
            Some(&subject.access_token.oauth_client_id)
        );
        assert!(route.route_retained);
        let (details, _) = read_source_task(db.a.pool(), &read, &route, source.as_uuid())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(details.task_type, "fixture.run");
        assert!(matches!(details.status, TaskState::Queued));
        assert!(
            !serde_json::to_string(&details)
                .unwrap()
                .contains("fixture-only-secret-body")
        );
        route.owner_subject = "another-subject".into();
        assert!(
            read_source_task(db.a.pool(), &read, &route, source.as_uuid())
                .await
                .unwrap()
                .is_none()
        );
        for id in [&parent_id, &child_id] {
            sqlx::query_file!(
                "src/state/task_routes/tests/expire.sql",
                id.as_str(),
                Utc::now() - chrono::TimeDelta::seconds(1)
            )
            .execute(db.a.pool())
            .await
            .unwrap();
        }
        state
            .prune_expired_task_routes(Utc::now(), veoveo_store::MaintenanceBatch::new(10).unwrap())
            .await
            .unwrap();
        let (rows, _) = state.observed_routes(&read, &filter, 1).await.unwrap();
        assert_eq!(rows[0].task, child_id);
        assert_eq!(rows[0].parent, Some(parent_id));
        assert!(!rows[0].route_retained);
        let (servers, next) = state
            .observed_servers(&read, None, None, None, 1)
            .await
            .unwrap();
        assert_eq!(servers.len(), 1);
        let (second, _) = state
            .observed_servers(&read, None, None, next.as_ref(), 1)
            .await
            .unwrap();
        assert_eq!(second.len(), 1);
        assert_ne!(servers[0].server, second[0].server);
    }
}
