//! Calls between servers: the RFC 8693 token exchange a registered server performs to
//! call other servers for its caller, and the admission of the token it receives at a
//! profile. The protocol is the SDK's
//! [calls between servers](https://github.com/VeoveoAI/veoveo-hub-sdk/blob/2ae51d84ae066f0de12f285aa662da9c15b79e4f/crates/veoveo-hub-sdk/src/registration/DESIGN.md#calls-between-servers).
use std::{collections::BTreeSet, sync::Arc};

pub(crate) mod authority;

use anyhow::Context;
use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use veoveo_audit_contract::AuditOutcome;
use veoveo_hub_sdk::{
    ActingServer, DelegatedCaller, DelegatingTask, DelegationContext, ExchangeGrant,
    ExchangedTokenVerifier, HubInternalIdentity, HubInternalTokenIssuer, HubInternalTokenVerifier,
    HubInternalTrustBundle, HubRequestContext, OpaqueTaskId, TokenAudience, TokenIssuer,
    calls::{
        ACCESS_TOKEN_TOKEN_TYPE, TASK_TOKEN_TYPE, TokenErrorCode, TokenErrorResponse,
        TokenExchangeResponse,
    },
    registration::{
        ClientMetadata, GrantType, PermissionsDetail, ResourceIndicator,
        assertion::{CLIENT_ASSERTION_TYPE, asserted_client, verify_client_assertion},
    },
};
use veoveo_types::{OAuthClientId, PermissionName, ServerSlug};

use crate::{
    AuthenticatedSubject, HubCatalog, HubCatalogHandle, HubState,
    audit::{ExchangeRefusal, ExchangeSubjectKind, TokenExchange, hub_audit},
    contract::AuthorizationServerId,
    control_plane::HubProfile,
    registration::RegistrationService,
};

/// The longest an exchanged token lives when its subject is a Task.
pub const TASK_DELEGATION_LIFETIME: TimeDelta = TimeDelta::minutes(5);
/// The replay guard's authorization server for registered servers' assertions.
const REGISTERED_SERVERS: &str = "registered-servers";

/// A call another registered server made for its caller through the Hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectDelegation {
    pub acting_server: ActingServer,
    /// The permissions the exchange granted; the call carries no others.
    pub permissions: BTreeSet<PermissionName>,
    /// The calling server's Task the delegation lasts as long as, and which the call
    /// names as provenance.
    pub task: Option<OpaqueTaskId>,
    /// Original signed caller context, distinct from this HTTP request's audit context.
    pub request_context: HubRequestContext,
    /// Earlier server actors and originating Task constraints from the SDK protocol.
    pub context: Option<DelegationContext>,
    /// Forwarding and further exchanges cannot renew the admitted grant.
    pub expires_at: DateTime<Utc>,
}

impl SubjectDelegation {
    /// `granted` narrowed to what this delegation carries.
    pub fn narrow(&self, granted: BTreeSet<PermissionName>) -> BTreeSet<PermissionName> {
        authority::Permissions::narrow(granted, &self.permissions)
    }

    /// The Task that constrains this delegation's chain: the one its context names, or
    /// else the acting server's own Task. A Task this delegation's call creates names it
    /// as its parent.
    pub fn delegating_task(&self) -> Option<DelegatingTask> {
        self.context
            .as_ref()
            .and_then(|context| context.task.clone())
            .or_else(|| {
                self.task.clone().map(|task| DelegatingTask {
                    server: self.acting_server.server.clone(),
                    deployment: self.acting_server.deployment,
                    task,
                })
            })
    }

    /// The caller a Task this delegation's call creates acts for: the delegation's
    /// person, with the call's servers, the acting server last, and no Task, so the new
    /// Task's own constrains its chain. Recording the Task sets the deadline.
    pub fn child_caller(&self, mut caller: DelegatedCaller) -> DelegatedCaller {
        let mut actors = self
            .context
            .as_ref()
            .map(|context| context.actors.clone())
            .unwrap_or_default();
        actors.push(self.acting_server.clone());
        caller.delegation_context = Some(DelegationContext {
            actors,
            task: None,
            expires_at: self.expires_at,
        });
        caller
    }
}

/// Whether `presented` continues the caller a Task's route recorded: the same person,
/// client, authority and request context, through a chain that begins with the servers
/// the route recorded. A route recorded with no servers admits any chain.
pub(crate) fn continues(recorded: &DelegatedCaller, presented: &DelegatedCaller) -> bool {
    let person = |caller: &DelegatedCaller| DelegatedCaller {
        delegation_context: None,
        ..caller.clone()
    };
    let servers = |caller: &DelegatedCaller| {
        caller
            .delegation_context
            .as_ref()
            .map_or(Vec::new(), |context| context.actors.clone())
    };
    person(recorded) == person(presented) && servers(presented).starts_with(&servers(recorded))
}

// Keep the native ordered-set operations at the extraction boundary; no list
// projection or replacement membership algorithm is needed by production.
impl authority::Permissions<PermissionName> for BTreeSet<PermissionName> {
    fn contains(&self, permission: &PermissionName) -> bool {
        self.contains(permission)
    }

    fn is_empty(&self) -> bool {
        self.is_empty()
    }

    fn narrow(self, carried: &Self) -> Self {
        self.into_iter()
            .filter(|permission| carried.contains(permission))
            .collect()
    }
}

impl authority::Uses<BTreeSet<PermissionName>, PermissionName> for BTreeSet<&PermissionName> {
    fn first_undeclared(&self, requested: &BTreeSet<PermissionName>) -> Option<PermissionName> {
        requested
            .iter()
            .find(|permission| !self.contains(permission))
            .cloned()
    }
}

impl authority::ResourceKey<String> for ResourceIndicator {
    fn matches(&self, requested: &String) -> bool {
        requested == self.as_str()
    }
}

struct CurrentPermissions<'a> {
    catalog: &'a HubCatalog,
    caller: &'a DelegatedCaller,
}

impl authority::Held<BTreeSet<PermissionName>> for CurrentPermissions<'_> {
    fn held(&self, requested: &BTreeSet<PermissionName>) -> BTreeSet<PermissionName> {
        let installation = &self.catalog.control_plane().authorization;
        self.catalog
            .registrations()
            .iter()
            .flat_map(|server| {
                crate::policy::granted_permissions(
                    installation,
                    &server.authorization,
                    &self.caller.request_context.principal,
                )
            })
            .filter(|permission| requested.contains(permission))
            .collect()
    }
}

/// One RFC 8693 token request as the token endpoint read it.
#[derive(Debug, Default, Deserialize)]
pub struct TokenExchangeRequest {
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_assertion_type: Option<String>,
    #[serde(default)]
    pub client_assertion: Option<String>,
    #[serde(default)]
    pub subject_token: Option<String>,
    #[serde(default)]
    pub subject_token_type: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub authorization_details: Option<String>,
    #[serde(default)]
    pub requested_token_type: Option<String>,
    #[serde(default)]
    pub actor_token: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

/// Why an exchange issued no token: an RFC 6749 §5.2 error.
#[derive(Debug)]
pub struct TokenExchangeRefusal {
    pub error: TokenErrorCode,
    pub description: String,
}

impl TokenExchangeRefusal {
    fn new(error: TokenErrorCode, description: impl Into<String>) -> Self {
        Self {
            error,
            description: description.into(),
        }
    }

    fn unavailable(error: anyhow::Error) -> Self {
        tracing::error!(error = %format!("{error:#}"), "token exchange state unavailable");
        Self::new(
            TokenErrorCode::ServerError,
            "the Hub cannot judge the exchange now",
        )
    }

    /// The RFC 6749 §5.2 response document.
    pub fn response(&self) -> TokenErrorResponse {
        TokenErrorResponse {
            error: self.error,
            error_description: Some(self.description.clone()),
        }
    }

    fn audit_refusal(&self) -> Option<ExchangeRefusal> {
        Some(match self.error {
            TokenErrorCode::InvalidRequest => ExchangeRefusal::InvalidRequest,
            TokenErrorCode::UnauthorizedClient => ExchangeRefusal::UnauthorizedClient,
            TokenErrorCode::InvalidGrant => ExchangeRefusal::InvalidGrant,
            TokenErrorCode::InvalidTarget => ExchangeRefusal::InvalidTarget,
            TokenErrorCode::InvalidAuthorizationDetails => {
                ExchangeRefusal::InvalidAuthorizationDetails
            }
            TokenErrorCode::ServerError => ExchangeRefusal::ServerError,
            _ => return None,
        })
    }
}

/// A token presented at a profile that the Hub issued in an exchange, and why it
/// was refused.
#[derive(Debug)]
pub enum ExchangedAdmission {
    /// Not an exchanged token: the profile's authorization servers judge it.
    NotExchanged,
    Admitted(Box<AuthenticatedSubject>),
    Refused(&'static str),
    Unavailable(anyhow::Error),
}

/// The exchange and the admission of its tokens.
#[derive(Clone)]
pub struct DelegationService {
    inner: Arc<Inner>,
}

struct Inner {
    registrations: RegistrationService,
    catalog: HubCatalogHandle,
    hub: HubState,
    issuer: HubInternalTokenIssuer,
    issuer_id: TokenIssuer,
    trust: HubInternalTrustBundle,
    exchanged: ExchangedTokenVerifier,
    token_endpoint: url::Url,
}

/// An issued token, its subject and the number of permissions the server requested.
type Granted = (TokenExchangeResponse, Subject, u32);
/// A refusal, the subject when it was verified, and the number of requested permissions.
type Refused = Box<(TokenExchangeRefusal, Option<Subject>, u32)>;

/// A verified exchange subject: whom the token acts for, until when, and through which
/// profile.
#[derive(Clone)]
struct Subject {
    kind: ExchangeSubjectKind,
    caller: DelegatedCaller,
    profile: veoveo_hub_sdk::HubProfileId,
    expires_at: DateTime<Utc>,
    task: Option<OpaqueTaskId>,
}

impl DelegationService {
    /// `issuer` signs forwarded and exchanged tokens with the key the registration
    /// identity publishes.
    pub fn new(
        registrations: RegistrationService,
        catalog: HubCatalogHandle,
        hub: HubState,
        issuer: HubInternalTokenIssuer,
    ) -> anyhow::Result<Self> {
        let issuer_id = registrations.issuer().clone();
        let trust = HubInternalTrustBundle::from_key_set(registrations.access_token_keys())?;
        let token_endpoint = registrations.token_endpoint();
        Ok(Self {
            inner: Arc::new(Inner {
                exchanged: ExchangedTokenVerifier::new(issuer_id.clone(), trust.clone()),
                registrations,
                catalog,
                hub,
                issuer,
                issuer_id,
                trust,
                token_endpoint,
            }),
        })
    }

    /// The token endpoint registered servers exchange tokens at.
    pub fn token_endpoint(&self) -> &url::Url {
        &self.inner.token_endpoint
    }

    /// RFC 8693 §2: exchange a subject for a token that calls other servers through
    /// one profile, carrying the requested uses the caller holds.
    pub async fn exchange(
        &self,
        request: TokenExchangeRequest,
    ) -> Result<TokenExchangeResponse, TokenExchangeRefusal> {
        use TokenErrorCode::*;
        if request.actor_token.is_some() || request.audience.is_some() || request.scope.is_some() {
            return Err(TokenExchangeRefusal::new(
                InvalidRequest,
                "actor_token, audience and scope are not part of this exchange; name the profile with resource and permissions with authorization_details",
            ));
        }
        if request
            .requested_token_type
            .as_deref()
            .is_some_and(|kind| kind != ACCESS_TOKEN_TOKEN_TYPE)
        {
            return Err(TokenExchangeRefusal::new(
                InvalidRequest,
                "the exchange issues access tokens only",
            ));
        }
        let (client, metadata) = self.authenticate(&request).await?;
        let slug = metadata.slug().clone();
        let outcome = self.grant(&request, &client, &metadata).await;
        self.audit(&slug, &outcome).await;
        outcome
            .map(|(response, _, _)| response)
            .map_err(|refused| refused.0)
    }

    /// RFC 7523 client authentication of a registered server with its pinned key.
    async fn authenticate(
        &self,
        request: &TokenExchangeRequest,
    ) -> Result<(OAuthClientId, ClientMetadata), TokenExchangeRefusal> {
        let invalid = || {
            TokenExchangeRefusal::new(
                TokenErrorCode::InvalidClient,
                "client authentication failed",
            )
        };
        let (Some(CLIENT_ASSERTION_TYPE), Some(assertion)) = (
            request.client_assertion_type.as_deref(),
            request.client_assertion.as_deref(),
        ) else {
            return Err(invalid());
        };
        let client = match request.client_id.as_deref().map(str::trim) {
            Some(named) if !named.is_empty() => OAuthClientId::parse(named).ok(),
            _ => asserted_client(assertion),
        }
        .ok_or_else(invalid)?;
        let metadata = self
            .inner
            .registrations
            .registered_client(&client)
            .ok_or_else(invalid)?;
        let verified = verify_client_assertion(
            assertion,
            &client,
            metadata.key(),
            &self.inner.token_endpoint,
            Utc::now(),
        )
        .map_err(|error| {
            tracing::warn!(%client, %error, "rejected a registered server's client assertion");
            invalid()
        })?;
        let fresh = self
            .inner
            .hub
            .record_client_assertion_jti(
                &AuthorizationServerId::parse(REGISTERED_SERVERS).expect("a constant identifier"),
                &client,
                &verified.jwt_id,
                verified.expires_at,
                Utc::now(),
            )
            .await
            .map_err(TokenExchangeRefusal::unavailable)?;
        if !fresh {
            tracing::warn!(%client, "rejected a replayed client assertion");
            return Err(invalid());
        }
        if !metadata.grant_types.contains(&GrantType::TokenExchange) {
            return Err(TokenExchangeRefusal::new(
                TokenErrorCode::UnauthorizedClient,
                "the registration declares no uses and no calls to the Hub, so it holds no token exchange grant",
            ));
        }
        Ok((client, metadata))
    }

    async fn grant(
        &self,
        request: &TokenExchangeRequest,
        client: &OAuthClientId,
        metadata: &ClientMetadata,
    ) -> Result<Granted, Refused> {
        let subject = self
            .subject(request, metadata)
            .await
            .map_err(|refusal| Box::new((refusal, None, 0)))?;
        let snapshot = self.inner.catalog.snapshot();
        let mut authenticated = subject_of(&subject.caller, None);
        let admitted = crate::execution::admit_execution(
            &self.inner.hub,
            snapshot.catalog(),
            &mut authenticated,
        )
        .await
        .map_err(|error| {
            Box::new((
                TokenExchangeRefusal::new(
                    TokenErrorCode::InvalidGrant,
                    format!("the captured execution selection is unavailable: {error}"),
                ),
                Some(subject.clone()),
                0,
            ))
        })?;
        let selected = snapshot.selected(&admitted.composition);
        match self.issue(request, client, metadata, &subject, &selected.current()) {
            Ok((response, requested)) => Ok((response, subject, requested)),
            Err((refusal, requested)) => Err(Box::new((refusal, Some(subject), requested))),
        }
    }

    /// Issue the token for a verified subject: the requested uses, checked against the
    /// declaration, the subject's profile and the registered providers, narrowed to what
    /// the caller holds. Both outcomes carry the number of requested permissions.
    fn issue(
        &self,
        request: &TokenExchangeRequest,
        client: &OAuthClientId,
        metadata: &ClientMetadata,
        subject: &Subject,
        catalog: &HubCatalog,
    ) -> Result<(TokenExchangeResponse, u32), (TokenExchangeRefusal, u32)> {
        use TokenErrorCode::*;
        let slug = metadata.slug();
        let uses: BTreeSet<&PermissionName> = metadata.authorization.uses.iter().collect();
        let requested: BTreeSet<PermissionName> = match request.authorization_details.as_deref() {
            None => uses
                .iter()
                .map(|permission| (*permission).clone())
                .collect(),
            Some(details) => match serde_json::from_str::<Vec<PermissionsDetail>>(details) {
                Ok(details) if !details.is_empty() => details
                    .into_iter()
                    .flat_map(|detail| detail.actions)
                    .collect(),
                _ => {
                    return Err((
                        TokenExchangeRefusal::new(
                            InvalidAuthorizationDetails,
                            "authorization_details must hold permissions details",
                        ),
                        0,
                    ));
                }
            },
        };
        let count = u32::try_from(requested.len()).unwrap_or(u32::MAX);
        let refuse =
            |error, description: String| (TokenExchangeRefusal::new(error, description), count);
        let declared = authority::declare(requested, &uses).map_err(|undeclared| {
            refuse(
                InvalidAuthorizationDetails,
                format!("{slug} declares no use of {undeclared}"),
            )
        })?;
        let destination = match catalog.profile(&subject.profile) {
            None => authority::Destination::MissingProfile,
            Some(profile) => match ResourceIndicator::parse(profile.protected_resource.as_str()) {
                Ok(resource) => authority::Destination::Resource(resource),
                Err(_) => authority::Destination::InvalidResource,
            },
        };
        let addressed = authority::address(declared, destination, request.resource.as_ref())
            .map_err(|reason| {
                refuse(
                    InvalidTarget,
                    match reason {
                        authority::TargetRefusal::MissingProfile => {
                            "the subject's profile is gone".into()
                        }
                        authority::TargetRefusal::InvalidResource => {
                            "the profile's resource is no URL".into()
                        }
                        authority::TargetRefusal::OtherResource(resource) => format!(
                            "resource must be {resource}, the profile the subject came through"
                        ),
                        authority::TargetRefusal::MissingProviders => {
                            unreachable!("address does not discover providers")
                        }
                    },
                )
            })?;
        let missing = missing_providers(catalog, &addressed.requested);
        let provided = authority::provide(addressed, &missing).map_err(|_| {
            refuse(
                InvalidTarget,
                format!("no registered server provides {}", missing.join(", ")),
            )
        })?;
        let grant = authority::grant(
            provided,
            &CurrentPermissions {
                catalog,
                caller: &subject.caller,
            },
            authority::Context {
                profile: subject.profile.clone(),
                caller: subject.caller.clone(),
                actor: ActingServer {
                    deployment: metadata.registration.deployment,
                    server: slug.clone(),
                    client: client.clone(),
                },
                task: subject.task.clone(),
                deadline: subject.expires_at,
            },
        );
        let issued = self
            .inner
            .issuer
            .issue_exchanged(ExchangeGrant {
                profile: grant.context.profile,
                resource: grant.resource,
                caller: grant.context.caller,
                acting_server: grant.context.actor,
                permissions: grant.permissions,
                task: grant.context.task,
                expires_at: grant.context.deadline,
            })
            .map_err(|error| {
                refuse(
                    InvalidGrant,
                    format!("the subject cannot be delegated: {error}"),
                )
            })?;
        let expires_in = (issued.identity.expires_at - Utc::now())
            .num_seconds()
            .max(1) as u64;
        Ok((
            TokenExchangeResponse {
                access_token: issued.bearer_token,
                issued_token_type: ACCESS_TOKEN_TOKEN_TYPE.into(),
                token_type: "Bearer".into(),
                expires_in,
                authorization_details: (!issued.identity.permissions.is_empty())
                    .then(|| PermissionsDetail::new(issued.identity.permissions.clone()))
                    .into_iter()
                    .collect(),
            },
            count,
        ))
    }

    /// The caller the subject acts for, and until when.
    async fn subject(
        &self,
        request: &TokenExchangeRequest,
        metadata: &ClientMetadata,
    ) -> Result<Subject, TokenExchangeRefusal> {
        use TokenErrorCode::*;
        let slug = metadata.slug();
        match (
            request.subject_token.as_deref(),
            request.subject_token_type.as_deref(),
        ) {
            (Some(token), Some(ACCESS_TOKEN_TOKEN_TYPE)) => {
                let identity = self.forwarded(token, metadata).ok_or_else(|| {
                    TokenExchangeRefusal::new(
                        InvalidGrant,
                        format!("the subject token is no live forwarded token of {slug}"),
                    )
                })?;
                let caller = DelegatedCaller::of(&identity).map_err(|_| {
                    TokenExchangeRefusal::new(
                        InvalidGrant,
                        "the subject token cannot continue its caller context",
                    )
                })?;
                if let Some(task) = identity.delegating_task() {
                    self.require_task(&task, &caller, &identity.profile).await?;
                }
                Ok(Subject {
                    kind: ExchangeSubjectKind::Request,
                    caller,
                    profile: identity.profile,
                    expires_at: identity.expires_at,
                    task: None,
                })
            }
            (Some(task), Some(TASK_TOKEN_TYPE)) => {
                let task = OpaqueTaskId::parse(task).map_err(|_| {
                    TokenExchangeRefusal::new(InvalidGrant, "the subject is no Task identifier")
                })?;
                let delegation = self
                    .inner
                    .hub
                    .task_delegation(slug, metadata.registration.deployment, task.as_str())
                    .await
                    .map_err(TokenExchangeRefusal::unavailable)?
                    .ok_or_else(|| {
                        TokenExchangeRefusal::new(
                            InvalidGrant,
                            format!(
                                "{slug} has no Task {task} that a call through the Hub created"
                            ),
                        )
                    })?;
                self.require_task(
                    &DelegatingTask {
                        deployment: metadata.registration.deployment,
                        server: slug.clone(),
                        task: task.clone(),
                    },
                    &delegation.caller,
                    &delegation.profile,
                )
                .await?;
                Ok(Subject {
                    kind: ExchangeSubjectKind::Task,
                    caller: delegation.caller,
                    profile: delegation.profile,
                    expires_at: (Utc::now() + TASK_DELEGATION_LIFETIME).min(delegation.expires_at),
                    task: Some(task),
                })
            }
            (Some(_), Some(other)) => Err(TokenExchangeRefusal::new(
                InvalidRequest,
                format!("subject_token_type {other} is not supported"),
            )),
            _ => Err(TokenExchangeRefusal::new(
                InvalidRequest,
                "subject_token and subject_token_type are required",
            )),
        }
    }

    /// Check the original native route, caller, Task and session independently of
    /// whichever server is now the immediate actor. No positive result is cached.
    async fn task_refusal(
        &self,
        task: &DelegatingTask,
        caller: &DelegatedCaller,
        profile: &veoveo_hub_sdk::HubProfileId,
    ) -> anyhow::Result<Option<&'static str>> {
        let Some(route) = self
            .inner
            .hub
            .task_delegation(&task.server, task.deployment, task.task.as_str())
            .await?
        else {
            return Ok(Some("the originating Task's delegation route has ended"));
        };
        if route.profile != *profile || !continues(&route.caller, caller) {
            return Ok(Some("the originating Task's profile or caller differs"));
        }
        if !self
            .inner
            .hub
            .task_live(&task.server, task.deployment, task.task.as_str(), caller)
            .await?
        {
            return Ok(Some("the originating Task has ended"));
        }
        let session = self
            .inner
            .hub
            .caller_session(&caller.request_context.access_token)
            .await?;
        let saved = &caller.request_context.principal;
        let signed_in = match signed_in_principal(saved, session) {
            Ok(principal) => principal,
            Err(reason) => return Ok(Some(reason)),
        };
        if self
            .inner
            .catalog
            .snapshot()
            .catalog()
            .lost_group_or_role(saved, signed_in)
        {
            return Ok(Some("the caller's groups changed since the Task started"));
        }
        Ok(None)
    }

    async fn require_task(
        &self,
        task: &DelegatingTask,
        caller: &DelegatedCaller,
        profile: &veoveo_hub_sdk::HubProfileId,
    ) -> Result<(), TokenExchangeRefusal> {
        if let Some(reason) = self
            .task_refusal(task, caller, profile)
            .await
            .map_err(TokenExchangeRefusal::unavailable)?
        {
            return Err(TokenExchangeRefusal::new(
                TokenErrorCode::InvalidGrant,
                reason,
            ));
        }
        Ok(())
    }

    /// A forwarded token the Hub addressed to the registered server `metadata`.
    fn forwarded(&self, token: &str, metadata: &ClientMetadata) -> Option<HubInternalIdentity> {
        HubInternalTokenVerifier::new(
            self.inner.issuer_id.clone(),
            TokenAudience {
                deployment: metadata.registration.deployment,
                server: metadata.slug().clone(),
                resource: ResourceIndicator::from(&metadata.registration.endpoint),
            },
            self.inner.trust.clone(),
        )
        .verify(token)
        .ok()
    }

    async fn audit(&self, server: &ServerSlug, outcome: &Result<Granted, Refused>) {
        let (subject, detail, audit_outcome, reason) = match outcome {
            Ok((response, subject, requested)) => (
                Some(subject),
                TokenExchange {
                    subject: Some(subject.kind),
                    requested: *requested,
                    granted: u32::try_from(response.permissions().len()).unwrap_or(u32::MAX),
                },
                AuditOutcome::Success,
                None,
            ),
            Err(refused) => {
                let (refusal, subject, requested) = &**refused;
                (
                    subject.as_ref(),
                    TokenExchange {
                        subject: subject.as_ref().map(|subject| subject.kind),
                        requested: *requested,
                        granted: 0,
                    },
                    match refusal.error {
                        TokenErrorCode::ServerError => AuditOutcome::Failure,
                        _ => AuditOutcome::Denied,
                    },
                    refusal.audit_refusal(),
                )
            }
        };
        let draft = (|| {
            let detail = hub_audit().detail(&detail)?;
            let target = crate::audit::server_target(server)?;
            let draft = match subject {
                Some(subject) => {
                    subject_of(&subject.caller, None).audit_draft(detail, audit_outcome)
                }
                None => veoveo_audit_contract::AuditDraft::builder(
                    crate::request_observation::RequestObservation::current()
                        .map(|request| request.audit)
                        .unwrap_or_else(veoveo_audit_contract::AuditRequest::background),
                    detail,
                    audit_outcome,
                ),
            }
            .target(target);
            let draft = match reason {
                Some(reason) => draft.reason(crate::audit::code_reason(reason)),
                None => draft,
            };
            anyhow::Ok(draft.build()?)
        })();
        let recorded = match draft {
            Ok(draft) => self.inner.hub.record_audit(draft).await,
            Err(error) => Err(error),
        };
        if let Err(error) = recorded {
            tracing::error!(error = %format!("{error:#}"), %server, "token exchange audit failed");
        }
    }

    /// Admit a bearer presented at `profile` when the Hub issued it in an exchange.
    pub async fn admit(&self, token: &str, profile: &HubProfile) -> ExchangedAdmission {
        if !issued_by(token, &self.inner.issuer_id) {
            return ExchangedAdmission::NotExchanged;
        }
        let Ok(resource) = ResourceIndicator::parse(profile.protected_resource.as_str()) else {
            return ExchangedAdmission::Refused("the profile's resource is no URL");
        };
        let Ok(identity) = self.inner.exchanged.verify(token, &resource) else {
            return ExchangedAdmission::Refused("invalid exchanged token");
        };
        if identity.profile != profile.id {
            return ExchangedAdmission::Refused("the token is another profile's");
        }
        if let Some(task) = identity.delegating_task() {
            match self
                .task_refusal(&task, &identity.caller, &identity.profile)
                .await
                .context("failed to read originating Task authority")
            {
                Ok(None) => {}
                Ok(Some(reason)) => return ExchangedAdmission::Refused(reason),
                Err(error) => return ExchangedAdmission::Unavailable(error),
            }
        }
        ExchangedAdmission::Admitted(Box::new(subject_of(
            &identity.caller,
            Some(SubjectDelegation {
                acting_server: identity.acting_server,
                permissions: identity.permissions,
                task: identity.task,
                request_context: identity.caller.request_context.clone(),
                context: identity.caller.delegation_context.clone(),
                expires_at: identity.expires_at,
            }),
        )))
    }
}

/// Whether a JWT names `issuer` as its `iss`, before any verification.
fn issued_by(token: &str, issuer: &TokenIssuer) -> bool {
    #[derive(Deserialize)]
    struct Issuer {
        iss: String,
    }
    crate::auth::unverified_claims::<Issuer>(token)
        .is_some_and(|claims| claims.iss == issuer.as_str())
}

/// The permissions no registered server declares.
fn missing_providers(catalog: &HubCatalog, requested: &BTreeSet<PermissionName>) -> Vec<String> {
    requested
        .iter()
        .filter(|permission| {
            !catalog
                .registrations()
                .iter()
                .any(|server| server.authorization.permission(permission).is_some())
        })
        .map(ToString::to_string)
        .collect()
}

/// The subject of a call another server makes for `caller`: the caller as the Hub
/// authenticated it, in this request.
fn subject_of(
    caller: &DelegatedCaller,
    delegation: Option<SubjectDelegation>,
) -> AuthenticatedSubject {
    AuthenticatedSubject {
        execution: Some(caller.request_context.execution.clone()),
        extensions: Default::default(),
        audit: crate::request_observation::RequestObservation::current()
            .map(|request| request.audit)
            .unwrap_or_else(veoveo_audit_contract::AuditRequest::background),
        access_token: caller.request_context.access_token.clone(),
        principal: caller.request_context.principal.clone(),
        actor: caller.actor.clone(),
        principal_display_name: None,
        authority: caller.authority.clone(),
        delegation,
    }
}

/// The principal a Task's caller signed in as, which its groups now are computed from, or
/// why the Task no longer acts for the caller. A session revoked for a replayed refresh
/// token, or one the Hub deleted, ends the delegation; a caller bound to no session, such
/// as a service, holds no identity provider groups beyond the installation's.
fn signed_in_principal(
    saved: &veoveo_hub_sdk::Principal,
    session: crate::CallerSession,
) -> Result<veoveo_hub_sdk::Principal, &'static str> {
    match session {
        crate::CallerSession::Stored { replayed: true, .. } => {
            Err("the caller's session was revoked after a refresh token was replayed")
        }
        crate::CallerSession::Stored { principal, .. } if principal.id == saved.id => {
            Ok(*principal)
        }
        crate::CallerSession::Stored { .. } => Err("the caller's session names another principal"),
        crate::CallerSession::Deleted => Err("the caller's session has ended"),
        crate::CallerSession::Unbound => Ok(veoveo_hub_sdk::Principal {
            groups: BTreeSet::new(),
            group_roles: BTreeSet::new(),
            ..saved.clone()
        }),
    }
}

#[cfg(test)]
mod authority_adapter_tests {
    use super::*;
    use crate::control_plane::{
        GrantSubject, HubControlPlane, InstallationAuthorization, InstallationRole, RoleGrant,
    };
    use authority::{Held, Permissions, ResourceKey, Uses};
    use veoveo_hub_sdk::registration::{
        Access, AuthorizationDeclaration, PermissionDeclaration, Risk,
    };
    use veoveo_hub_sdk::{
        AccessTokenSubject, Principal, PrincipalKind, ProtectedResourceId, TokenSubject,
    };
    use veoveo_types::{
        DelegationId, InvocationAuthority, InvocationMode, InvocationProvenance, PolicyVersion,
        PrincipalId, ResourceTypeName, RoleId, TenantId,
    };

    // These fixtures own held-fixture and its permissions. No network, signature
    // verification or outer profile admission is exercised by these method tests.
    fn held_permission(name: &str, access: Access, risks: &[Risk]) -> PermissionDeclaration {
        PermissionDeclaration {
            permission: PermissionName::parse(name).unwrap(),
            resource: ResourceTypeName::parse("held-fixture.records").unwrap(),
            access,
            risks: risks.iter().copied().collect(),
        }
    }

    fn held_caller(subject: &str) -> DelegatedCaller {
        let issuer = TokenIssuer::parse("https://held-fixture.test").unwrap();
        let principal = Principal {
            id: PrincipalId::parse(format!("{issuer}#{subject}")).unwrap(),
            kind: PrincipalKind::User,
            issuer: issuer.clone(),
            subject: TokenSubject::parse(subject).unwrap(),
            tenant: Some(TenantId::parse("held-fixture").unwrap()),
            groups: BTreeSet::new(),
            group_roles: BTreeSet::new(),
            roles: BTreeSet::new(),
            scopes: BTreeSet::new(),
            data_labels: BTreeSet::new(),
            assurances: BTreeSet::new(),
            authenticated_at: None,
        };
        let client = OAuthClientId::parse("held-fixture-delegate").unwrap();
        let mut actor = principal.clone();
        actor.id = PrincipalId::parse(format!("{issuer}#{client}")).unwrap();
        actor.subject = TokenSubject::parse(client.as_str()).unwrap();
        actor.kind = PrincipalKind::Service;
        let delegation_id = DelegationId::parse("held-fixture-delegation").unwrap();
        let authority = InvocationAuthority {
            tenant: principal.tenant.clone().unwrap(),
            policy_revision: PolicyVersion::parse("fixture-policy-v1").unwrap(),
            provenance: InvocationProvenance::Delegated {
                initiator: principal.id.clone(),
                delegation_id: delegation_id.clone(),
            },
        };
        let now = Utc::now();
        let request_context = HubRequestContext {
            app: None,
            execution: veoveo_hub_sdk::hosting::testing::execution_context(),
            audit: veoveo_audit_contract::AuditRequest::background(),
            access_token: AccessTokenSubject {
                issuer,
                subject: principal.subject.clone(),
                oauth_client_id: client.clone(),
                session_family: None,
                audience: ProtectedResourceId::parse("https://held-fixture.test/mcp/fixture")
                    .unwrap(),
                invocation_mode: InvocationMode::Delegated,
                initiator: Some(principal.id.clone()),
                delegation_id: Some(delegation_id),
                scopes: principal.scopes.clone(),
                jwt_id: None,
                issued_at: now,
                not_before: None,
                expires_at: now + TimeDelta::minutes(5),
            },
            principal,
        };
        request_context.validate_for(&actor, &authority).unwrap();
        DelegatedCaller {
            client,
            actor,
            authority,
            request_context,
            delegation_context: None,
        }
    }

    fn held_catalog(grantee: &PrincipalId) -> HubCatalog {
        let mut plane: HubControlPlane = serde_json::from_value(serde_json::json!({
            "identityProviders": [], "authorizationServers": [], "profiles": [],
            "tenants": [], "policies": [], "dataLabels": [], "oidcClients": []
        }))
        .unwrap();
        let role = RoleId::parse("held-fixture-reader").unwrap();
        plane.authorization = InstallationAuthorization {
            roles: vec![InstallationRole {
                name: role.clone(),
                access: BTreeSet::from([Access::Read]),
                permissions: None,
                risks: BTreeSet::new(),
            }],
            grants: vec![RoleGrant {
                role,
                subject: GrantSubject::Principal(grantee.clone()),
                tenant: None,
            }],
            ..Default::default()
        };
        HubCatalog::from_control_plane(plane, crate::test_catalog::binding()).unwrap()
    }

    fn held_providers() -> (
        crate::registration::RegisteredServer,
        crate::registration::RegisteredServer,
    ) {
        let mut granting = crate::test_catalog::registered_server(
            "held-fixture",
            "https://held-fixture.test/mcp/allowed",
        );
        granting.authorization = Arc::new(AuthorizationDeclaration {
            permissions: vec![
                held_permission("held-fixture.records.read", Access::Read, &[]),
                held_permission("held-fixture.records.extra", Access::Read, &[]),
                held_permission("held-fixture.records.write", Access::Write, &[]),
            ],
            requirements: Default::default(),
            uses: Vec::new(),
            calls_hub: false,
        });
        let mut refusing = crate::test_catalog::registered_server(
            "held-fixture",
            "https://held-fixture.test/mcp/refusing",
        );
        refusing.client_id = OAuthClientId::parse("held-fixture-refusing").unwrap();
        refusing.authorization = Arc::new(AuthorizationDeclaration {
            permissions: vec![held_permission(
                "held-fixture.records.read",
                Access::Read,
                &[Risk::Sensitive],
            )],
            requirements: Default::default(),
            uses: Vec::new(),
            calls_hub: false,
        });
        (granting, refusing)
    }

    #[test]
    fn the_callers_session_gives_the_principal_its_groups_are_computed_from() {
        use crate::CallerSession;
        use veoveo_hub_sdk::{GroupMembership, GroupRole};
        let mut saved = held_caller("person").request_context.principal;
        let configured = veoveo_types::GroupId::parse("reviewers").unwrap();
        saved.groups.insert(configured.clone());
        saved.group_roles.insert(GroupMembership {
            group: configured,
            role: GroupRole::Admin,
        });
        let mut signed_in = saved.clone();
        signed_in.groups = BTreeSet::from([veoveo_types::GroupId::parse("idp-staff").unwrap()]);
        signed_in.group_roles = BTreeSet::new();
        let stored = |principal: &Principal, replayed| CallerSession::Stored {
            principal: Box::new(principal.clone()),
            replayed,
        };

        // A stored session gives its principal from sign-in, with the provider's groups.
        assert_eq!(
            signed_in_principal(&saved, stored(&signed_in, false)),
            Ok(signed_in.clone())
        );
        // A session revoked for a replay, deleted, or another principal's ends it.
        assert_eq!(
            signed_in_principal(&saved, stored(&signed_in, true)),
            Err("the caller's session was revoked after a refresh token was replayed")
        );
        assert_eq!(
            signed_in_principal(&saved, CallerSession::Deleted),
            Err("the caller's session has ended")
        );
        let someone = held_caller("someone").request_context.principal;
        assert_eq!(
            signed_in_principal(&saved, stored(&someone, false)),
            Err("the caller's session names another principal")
        );
        // A caller bound to no session has no provider groups: only configured ones count.
        let unbound = signed_in_principal(&saved, CallerSession::Unbound).unwrap();
        assert!(unbound.groups.is_empty() && unbound.group_roles.is_empty());
        assert_eq!(unbound.id, saved.id);
    }

    #[test]
    fn current_permissions_use_existential_raw_providers_and_filter_requested() {
        let caller = held_caller("original");
        let base = held_catalog(&caller.request_context.principal.id);
        let (granting, refusing) = held_providers();
        let requested = BTreeSet::from([
            PermissionName::parse("held-fixture.records.read").unwrap(),
            PermissionName::parse("held-fixture.records.write").unwrap(),
            PermissionName::parse("held-fixture.records.missing").unwrap(),
        ]);
        let expected =
            BTreeSet::from([PermissionName::parse("held-fixture.records.read").unwrap()]);
        for granting_newest in [false, true] {
            for reverse in [false, true] {
                let mut granting = granting.clone();
                let mut refusing = refusing.clone();
                let older = DateTime::from_timestamp(1_000, 0).unwrap();
                let newer = DateTime::from_timestamp(2_000, 0).unwrap();
                granting.registered_at = if granting_newest { newer } else { older };
                refusing.registered_at = if granting_newest { older } else { newer };
                let latest = if granting_newest {
                    granting.deployment
                } else {
                    refusing.deployment
                };
                let slug = granting.slug.clone();
                let servers = if reverse {
                    vec![refusing, granting]
                } else {
                    vec![granting, refusing]
                };
                let catalog = base
                    .with_registrations(crate::registration::RegistrationSnapshot::new(servers));
                assert_eq!(catalog.registrations().len(), 2);
                assert!(catalog.server(&slug).is_none());
                assert_eq!(
                    catalog
                        .registrations()
                        .namespaces()
                        .get(&slug)
                        .unwrap()
                        .routed,
                    latest
                );
                assert_eq!(
                    CurrentPermissions {
                        catalog: &catalog,
                        caller: &caller
                    }
                    .held(&requested),
                    expected,
                    "granting_newest={granting_newest}, reverse={reverse}"
                );
            }
        }
    }

    #[test]
    fn current_permissions_handle_empty_requests_and_catalogs() {
        let caller = held_caller("original");
        let empty = held_catalog(&caller.request_context.principal.id);
        let (granting, refusing) = held_providers();
        let catalog = empty.with_registrations(crate::registration::RegistrationSnapshot::new([
            granting, refusing,
        ]));
        let requested =
            BTreeSet::from([PermissionName::parse("held-fixture.records.read").unwrap()]);
        assert!(
            CurrentPermissions {
                catalog: &catalog,
                caller: &caller
            }
            .held(&BTreeSet::new())
            .is_empty()
        );
        assert!(empty.registrations().is_empty());
        assert!(
            CurrentPermissions {
                catalog: &empty,
                caller: &caller
            }
            .held(&requested)
            .is_empty()
        );
    }

    #[test]
    fn current_permissions_use_original_principal_instead_of_actor() {
        let caller = held_caller("original");
        assert_ne!(caller.actor.id, caller.request_context.principal.id);
        let (granting, _) = held_providers();
        let original = held_catalog(&caller.request_context.principal.id).with_registrations(
            crate::registration::RegistrationSnapshot::new([granting.clone()]),
        );
        let requested =
            BTreeSet::from([PermissionName::parse("held-fixture.records.read").unwrap()]);
        assert_eq!(
            CurrentPermissions {
                catalog: &original,
                caller: &caller
            }
            .held(&requested),
            requested
        );
        let other = held_caller("other");
        assert!(
            CurrentPermissions {
                catalog: &original,
                caller: &other
            }
            .held(&requested)
            .is_empty()
        );
        let actor_only = held_catalog(&caller.actor.id)
            .with_registrations(crate::registration::RegistrationSnapshot::new([granting]));
        assert!(
            CurrentPermissions {
                catalog: &actor_only,
                caller: &caller
            }
            .held(&requested)
            .is_empty()
        );
    }

    #[test]
    fn native_sets_select_first_undeclared_and_filter_without_changing_ordered_membership() {
        let permission = |name| PermissionName::parse(name).unwrap();
        let requested = BTreeSet::from([
            permission("upstream-a.records.read"),
            permission("upstream-b.records.read"),
            permission("upstream-c.records.read"),
        ]);
        let declared = BTreeSet::from([requested.first().unwrap()]);
        assert_eq!(
            declared.first_undeclared(&requested),
            Some(permission("upstream-b.records.read"))
        );
        let held = BTreeSet::from([
            permission("upstream-b.records.read"),
            permission("unrequested.records.read"),
        ]);
        assert_eq!(
            Permissions::narrow(requested, &held),
            BTreeSet::from([permission("upstream-b.records.read")])
        );
    }

    #[test]
    fn profile_resource_comparison_is_exact_and_does_not_parse_the_request() {
        let resource = ResourceIndicator::parse("https://hub.example/mcp/local").unwrap();
        assert!(resource.matches(&"https://hub.example/mcp/local".to_owned()));
        assert!(!resource.matches(&"https://hub.example/mcp/local/".to_owned()));
        assert!(!resource.matches(&" https://hub.example/mcp/local".to_owned()));
        assert!(!resource.matches(&"not a URL".to_owned()));
    }

    fn server(slug: &str) -> ActingServer {
        ActingServer {
            deployment: veoveo_hub_sdk::DeploymentId::parse("019a5b30-0000-7000-8000-00000000bcde")
                .unwrap(),
            server: ServerSlug::parse(slug).unwrap(),
            client: OAuthClientId::parse(format!("{slug}-0123456789abcd")).unwrap(),
        }
    }

    fn through(caller: &DelegatedCaller, servers: &[&str]) -> DelegatedCaller {
        let mut caller = caller.clone();
        caller.delegation_context = (!servers.is_empty()).then(|| DelegationContext {
            actors: servers.iter().map(|slug| server(slug)).collect(),
            task: None,
            expires_at: Utc::now() + TimeDelta::days(7),
        });
        caller
    }

    fn slugs(context: &DelegationContext) -> Vec<&str> {
        context
            .actors
            .iter()
            .map(|actor| actor.server.as_str())
            .collect()
    }

    #[test]
    fn a_route_admits_its_person_through_chains_that_begin_with_its_servers() {
        let person = held_caller("person");
        let child = through(&person, &["ledger"]);
        assert!(continues(&person, &person));
        // A route of the person's own Task admits any chain of theirs.
        assert!(continues(&person, &through(&person, &["ledger", "media"])));
        assert!(continues(&child, &child));
        // The context's deadline is no part of the caller.
        let mut renewed = child.clone();
        renewed.delegation_context.as_mut().unwrap().expires_at =
            Utc::now() + TimeDelta::minutes(5);
        assert!(continues(&child, &renewed));
        // A server the child calls continues its chain.
        assert!(continues(
            &child,
            &through(&person, &["ledger", "media", "artifact"])
        ));
        assert!(!continues(&child, &person));
        assert!(!continues(&child, &through(&person, &["media", "ledger"])));
        assert!(!continues(
            &child,
            &through(&held_caller("another"), &["ledger"])
        ));
        let mut other_client = child.clone();
        other_client.client = OAuthClientId::parse("another-client").unwrap();
        assert!(!continues(&child, &other_client));
    }

    #[test]
    fn a_child_task_keeps_the_calls_servers_and_names_the_task_its_call_came_from() {
        let person = held_caller("person");
        let delegation =
            |context: Option<DelegationContext>, task: Option<&str>| SubjectDelegation {
                acting_server: server("relay"),
                permissions: BTreeSet::new(),
                task: task.map(|task| OpaqueTaskId::parse(task).unwrap()),
                request_context: person.request_context.clone(),
                context,
                expires_at: Utc::now() + TimeDelta::seconds(60),
            };
        // From the relay Task the person's own call created: the parent is that Task.
        let from_task = delegation(None, Some("relay-task"));
        let child = from_task.child_caller(person.clone());
        let context = child.delegation_context.as_ref().unwrap();
        assert_eq!(slugs(context), ["relay"]);
        assert_eq!(context.task, None);
        assert_eq!(
            from_task.delegating_task(),
            Some(DelegatingTask {
                server: server("relay").server,
                deployment: server("relay").deployment,
                task: OpaqueTaskId::parse("relay-task").unwrap(),
            })
        );
        assert!(continues(&person, &child));
        // From a request that continues a ledger Task: the parent is the ledger Task.
        let origin = DelegatingTask {
            server: server("ledger").server,
            deployment: server("ledger").deployment,
            task: OpaqueTaskId::parse("ledger-task").unwrap(),
        };
        let nested = delegation(
            Some(DelegationContext {
                actors: vec![server("ledger")],
                task: Some(origin.clone()),
                expires_at: Utc::now() + TimeDelta::seconds(60),
            }),
            None,
        );
        let child = nested.child_caller(person.clone());
        let context = child.delegation_context.as_ref().unwrap();
        assert_eq!(slugs(context), ["ledger", "relay"]);
        assert_eq!(context.task, None);
        assert_eq!(nested.delegating_task(), Some(origin));
        // An inline call with no Task anywhere names no parent.
        assert_eq!(delegation(None, None).delegating_task(), None);
    }
}
