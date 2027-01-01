//! A fake OpenShell gateway: an in-process gRPC server that answers the requests the
//! factory and a Computer's custody handoff send from the workspaces, templates,
//! profiles, sandboxes and providers it keeps in memory, and records every request that
//! changes them. Like the real gateway, it records a created sandbox's
//! policy in its canonical form and refuses `UpdateConfig`, which needs the
//! `config:write` scope the Hub's identity does not hold. It stops a sandbox that is
//! ready, stopping, failed or in an automatic restart, and resets its restart count,
//! answers a stop of a stopped or completed sandbox without change and refuses one still
//! provisioning or starting for the first time; it starts a stopped, completed, failed
//! or starting sandbox at once and answers a start of a ready one without change. Any
//! other method is unimplemented. Once given the token endpoint of a profile's
//! `oauth2_client_credentials` refresh, a rotation mints the credential there with the
//! provider's refresh material; a rotation it does not mint reports a synthetic expiry.
//! When told to, it makes a created or started sandbox ready at once, as the compute
//! platform would after starting it. It refuses a TCP forwarding stream to a sandbox it
//! does not have, and otherwise relays the stream to the address it was given, or accepts
//! it without relaying bytes. It serves plain gRPC to the test and TLS to the Hub binary.
//! Like the real gateway, it gives each created template a new object ID and resource
//! version 1, deletes a template by name, and reports one Kubernetes compute driver; a
//! deleted sandbox is gone at once, and the request records whether it kept the
//! workspace. When told to, a delete instead marks the sandbox deleting and, like the
//! real gateway, answers only once the sandbox is gone, which a request that ends
//! before then does not stop; or it never ends, as a pod that does not stop.
//! Like the real gateway with `enable_sandbox_updates`, it serves
//! `SandboxUpdates/UpdateSandbox` beside `OpenShell`: it replaces a stopped sandbox's
//! command and environment when the request names the sandbox's current resource version,
//! which creation sets to 1 and every stop, start and update raises, and refuses an update
//! of a sandbox that is not stopped or of another version.

use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use openshell_sdk::{EdgeAuthInterceptor, OpenShellClient, raw::proto as p};
use tokio::sync::oneshot;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{
    Status,
    body::Body,
    codegen::http,
    server::{Grpc, NamedService, UnaryService},
};
use tonic_prost::ProstCodec;

/// A request that changes the gateway's state.
#[derive(Debug, Clone, PartialEq)]
#[allow(
    clippy::large_enum_variant,
    reason = "a test records a handful of requests"
)]
pub enum Call {
    CreateWorkspace(p::CreateWorkspaceRequest),
    CreateSandboxTemplate(p::CreateSandboxTemplateRequest),
    DeleteSandboxTemplate(p::DeleteSandboxTemplateRequest),
    CreateProvider(p::CreateProviderRequest),
    UpdateProvider(p::UpdateProviderRequest),
    DeleteProvider(p::DeleteProviderRequest),
    CreateSandbox(p::CreateSandboxRequest),
    StopSandbox(p::StopSandboxRequest),
    StartSandbox(p::StartSandboxRequest),
    UpdateSandbox(p::UpdateSandboxRequest),
    DeleteSandbox(p::DeleteSandboxRequest),
    ConfigureProviderRefresh(p::ConfigureProviderRefreshRequest),
    RotateProviderCredential(p::RotateProviderCredentialRequest),
}

#[derive(Default)]
struct State {
    calls: Vec<Call>,
    /// By workspace and name.
    sandboxes: BTreeMap<(String, String), p::Sandbox>,
    /// One-shot listing responses keyed by the requested continuation.
    sandbox_pages: HashMap<String, p::ListSandboxesResponse>,
    providers: BTreeMap<(String, String), p::Provider>,
    /// The refusal the next request of a method answers instead, by method.
    refusals: BTreeMap<String, Status>,
    observations_before_update: u32,
    /// Refresh configuration by workspace, provider and credential key.
    refresh: BTreeMap<(String, String, String), p::ConfigureProviderRefreshRequest>,
    /// Where a rotation mints, when set.
    token_url: Option<String>,
    workspaces: std::collections::BTreeSet<String>,
    /// By workspace and name.
    templates: BTreeMap<(String, String), p::SandboxWorkloadTemplate>,
    /// Global provider profiles by ID.
    profiles: BTreeMap<String, p::ProviderProfile>,
    /// Whether a created or started sandbox is ready at once.
    ready_on_start: bool,
    start_hold: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    /// Where a TCP forwarding stream is relayed, when set.
    forward_to: Option<std::net::SocketAddr>,
    /// Where a forwarding stream to one sandbox port is relayed instead, by port.
    forward_ports: HashMap<u32, std::net::SocketAddr>,
    /// How long a sandbox takes to go once deleted, when it does not go at once; `None`
    /// inside keeps it deleting for good.
    deletion: Option<Option<std::time::Duration>>,
}

#[derive(Clone, Default)]
pub struct Gateway {
    state: Arc<Mutex<State>>,
}

impl Gateway {
    /// Serve the fake on a loopback port, and a client of it.
    pub async fn start() -> (Self, OpenShellClient) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let gateway = Self::default();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(gateway.clone())
                .add_service(Updates(gateway.clone()))
                .serve_with_incoming(TcpListenerStream::new(listener)),
        );
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .unwrap()
            .connect_lazy();
        (
            gateway,
            OpenShellClient::from_parts(channel, EdgeAuthInterceptor::noop()),
        )
    }

    /// Serve the same gateway over TLS on another loopback port, with a certificate for
    /// 127.0.0.1 that a new authority signs. Returns its URL and the authority's PEM.
    pub async fn serve_tls(&self) -> (url::Url, String) {
        let authority_key = rcgen::KeyPair::generate().unwrap();
        let mut authority = rcgen::CertificateParams::new(Vec::new()).unwrap();
        authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        authority
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Fake gateway authority");
        let authority_certificate = authority.self_signed(&authority_key).unwrap();
        let issuer = rcgen::Issuer::new(authority, authority_key);
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let tls = tonic::transport::ServerTlsConfig::new().identity(
            tonic::transport::Identity::from_pem(certificate.pem(), key.serialize_pem()),
        );
        tokio::spawn(
            tonic::transport::Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(self.clone())
                .add_service(Updates(self.clone()))
                .serve_with_incoming(TcpListenerStream::new(listener)),
        );
        (
            url::Url::parse(&format!("https://{address}/")).unwrap(),
            authority_certificate.pem(),
        )
    }

    /// Answer the next request of `method` with `refusal`.
    pub fn refuse_next(&self, method: &str, refusal: Status) {
        self.state
            .lock()
            .unwrap()
            .refusals
            .insert(method.into(), refusal);
    }

    pub fn observe_before_updates(&self, count: u32) {
        self.state.lock().unwrap().observations_before_update = count;
    }

    /// The credentials of a provider.
    pub fn credentials(&self, workspace: &str, name: &str) -> Option<HashMap<String, String>> {
        self.state
            .lock()
            .unwrap()
            .providers
            .get(&(workspace.into(), name.into()))
            .map(|provider| provider.credentials.clone())
    }

    /// The recorded requests, which the next call no longer returns.
    pub fn take_calls(&self) -> Vec<Call> {
        std::mem::take(&mut self.state.lock().unwrap().calls)
    }

    pub fn sandbox(&self, workspace: &str, name: &str) -> Option<p::Sandbox> {
        self.state
            .lock()
            .unwrap()
            .sandboxes
            .get(&(workspace.into(), name.into()))
            .cloned()
    }

    pub fn sandbox_page(&self, token: &str, sandboxes: Vec<p::Sandbox>, next: &str) {
        self.state.lock().unwrap().sandbox_pages.insert(
            token.into(),
            p::ListSandboxesResponse {
                sandboxes,
                next_page_token: next.into(),
            },
        );
    }

    pub fn set_metadata(&self, workspace: &str, name: &str, metadata: p::ObjectMeta) {
        self.state
            .lock()
            .unwrap()
            .sandboxes
            .get_mut(&(workspace.into(), name.into()))
            .expect("the sandbox exists")
            .metadata = Some(metadata);
    }

    /// Remove a sandbox as OpenShell does one that never became ready.
    pub fn remove_sandbox(&self, workspace: &str, name: &str) {
        self.state
            .lock()
            .unwrap()
            .sandboxes
            .remove(&(workspace.into(), name.into()));
    }

    /// A provider the installation created in `workspace`, which sandboxes may attach.
    pub fn add_provider(&self, workspace: &str, name: &str) {
        self.state.lock().unwrap().providers.insert(
            (workspace.into(), name.into()),
            p::Provider {
                metadata: Some(p::ObjectMeta {
                    name: name.into(),
                    workspace: workspace.into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
    }

    pub fn providers(&self, workspace: &str) -> Vec<String> {
        self.state
            .lock()
            .unwrap()
            .providers
            .keys()
            .filter(|(owner, _)| owner == workspace)
            .map(|(_, name)| name.clone())
            .collect()
    }

    /// The value a workspace's provider holds for a credential key, if any.
    pub fn credential(&self, workspace: &str, provider: &str, key: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .providers
            .get(&(workspace.to_owned(), provider.to_owned()))
            .and_then(|provider| provider.credentials.get(key).cloned())
    }

    /// Mint rotated credentials at `url` with OAuth 2.0 client credentials, as the
    /// gateway does for a profile whose refresh names that token endpoint.
    pub fn set_token_url(&self, url: String) {
        self.state.lock().unwrap().token_url = Some(url);
    }

    /// The refresh material configured for a provider's credential.
    pub fn refresh_material(
        &self,
        workspace: &str,
        provider: &str,
        key: &str,
    ) -> Option<std::collections::HashMap<String, String>> {
        self.state
            .lock()
            .unwrap()
            .refresh
            .get(&(workspace.into(), provider.into(), key.into()))
            .map(|refresh| refresh.material.clone())
    }

    /// Serve `profile` as a global provider profile.
    pub fn set_profile(&self, profile: p::ProviderProfile) {
        self.state
            .lock()
            .unwrap()
            .profiles
            .insert(profile.id.clone(), profile);
    }

    /// Serve `template` in `workspace` under its name, as a new object.
    pub fn set_template(&self, workspace: &str, mut template: p::SandboxWorkloadTemplate) {
        let metadata = template.metadata.get_or_insert_default();
        metadata.workspace = workspace.into();
        metadata.id = uuid::Uuid::new_v4().to_string();
        metadata.resource_version = 1;
        let name = metadata.name.clone();
        self.state
            .lock()
            .unwrap()
            .templates
            .insert((workspace.into(), name), template);
    }

    /// Remove the template `name` of `workspace`.
    pub fn remove_template(&self, workspace: &str, name: &str) {
        self.state
            .lock()
            .unwrap()
            .templates
            .remove(&(workspace.into(), name.into()));
    }

    /// The template `name` of `workspace`.
    pub fn template(&self, workspace: &str, name: &str) -> Option<p::SandboxWorkloadTemplate> {
        self.state
            .lock()
            .unwrap()
            .templates
            .get(&(workspace.into(), name.into()))
            .cloned()
    }

    /// Make every sandbox ready as soon as it is created or started.
    pub fn ready_on_start(&self) {
        self.state.lock().unwrap().ready_on_start = true;
    }

    /// Signal after the next start takes effect and wait to deliver its reply.
    pub fn hold_start_reply(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (started, observed) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        let mut state = self.state.lock().unwrap();
        assert!(state.start_hold.replace((started, wait)).is_none());
        (observed, release)
    }

    /// Make a deleted sandbox deleting until `after` passes, then gone, and answer its
    /// delete only then; with `None` it stays deleting and the delete never answers.
    pub fn delete_slowly(&self, after: Option<std::time::Duration>) {
        self.state.lock().unwrap().deletion = Some(after);
    }

    /// Relay every TCP forwarding stream to `address`, as to the sandbox's listener.
    /// Relay a forwarding stream to the sandbox port `port` to `address`, whatever
    /// [`Self::forward_to`] names.
    pub fn forward_port(&self, port: u16, address: std::net::SocketAddr) {
        self.state
            .lock()
            .unwrap()
            .forward_ports
            .insert(u32::from(port), address);
    }

    pub fn forward_to(&self, address: std::net::SocketAddr) {
        self.state.lock().unwrap().forward_to = Some(address);
    }

    /// Replace a sandbox's start command, as one an earlier Hub created it with.
    pub fn set_command(&self, workspace: &str, name: &str, command: Vec<String>) {
        self.state
            .lock()
            .unwrap()
            .sandboxes
            .get_mut(&(workspace.into(), name.into()))
            .expect("the sandbox exists")
            .spec
            .get_or_insert_default()
            .command = command;
    }

    /// Replace a sandbox's status, as the compute platform's observations would.
    pub fn set_status(&self, workspace: &str, name: &str, status: p::SandboxStatus) {
        self.state
            .lock()
            .unwrap()
            .sandboxes
            .get_mut(&(workspace.into(), name.into()))
            .expect("the sandbox exists")
            .status = Some(status);
    }

    pub fn set_phase(&self, workspace: &str, name: &str, phase: p::SandboxPhase) {
        self.set_status(workspace, name, phase_status(phase));
    }

    fn handle(&self, method: &str, request: http::Request<Body>) -> BoxFuture {
        let state = self.state.clone();
        if let Some(refusal) = state.lock().unwrap().refusals.remove(method) {
            return Box::pin(async move { refusal.into_http() });
        }
        match method {
            "CreateProvider" => unary(request, move |request: p::CreateProviderRequest| {
                let mut state = state.lock().unwrap();
                let provider = request.provider.clone().unwrap_or_default();
                let name = provider
                    .metadata
                    .as_ref()
                    .map(|m| m.name.clone())
                    .unwrap_or_default();
                let key = (workspace(request.workspace_scope.as_ref())?, name);
                if state.providers.contains_key(&key) {
                    return Err(Status::already_exists("provider exists"));
                }
                state.providers.insert(key, provider);
                state.calls.push(Call::CreateProvider(request));
                Ok(p::ProviderResponse::default())
            }),
            // Like the gateway, credentials merge by key and a value replaces the held one.
            "UpdateProvider" => unary(request, move |request: p::UpdateProviderRequest| {
                let mut state = state.lock().unwrap();
                let update = request.provider.clone().unwrap_or_default();
                let name = update
                    .metadata
                    .as_ref()
                    .map(|m| m.name.clone())
                    .unwrap_or_default();
                let key = (workspace(request.workspace_scope.as_ref())?, name);
                let provider = state
                    .providers
                    .get_mut(&key)
                    .ok_or_else(|| Status::not_found("provider not found"))?;
                provider.credentials.extend(update.credentials);
                let provider = provider.clone();
                state.calls.push(Call::UpdateProvider(request));
                Ok(p::ProviderResponse {
                    provider: Some(provider),
                    ..Default::default()
                })
            }),
            "DeleteProvider" => unary(request, move |request: p::DeleteProviderRequest| {
                let mut state = state.lock().unwrap();
                let key = (
                    workspace(request.workspace_scope.as_ref())?,
                    request.name.clone(),
                );
                if state.providers.remove(&key).is_none() && !request.allow_missing {
                    return Err(Status::not_found("provider not found"));
                }
                state.calls.push(Call::DeleteProvider(request));
                Ok(p::DeleteProviderResponse::default())
            }),
            "CreateSandbox" => unary(request, move |request: p::CreateSandboxRequest| {
                let mut state = state.lock().unwrap();
                let key = (
                    workspace(request.workspace_scope.as_ref())?,
                    request.name.clone(),
                );
                if state.sandboxes.contains_key(&key) {
                    return Err(Status::already_exists("sandbox exists"));
                }
                for provider in request.spec.iter().flat_map(|spec| &spec.providers) {
                    if !state
                        .providers
                        .contains_key(&(key.0.clone(), provider.clone()))
                    {
                        return Err(Status::failed_precondition("provider not found"));
                    }
                }
                let mut spec = request.spec.clone();
                // A sandbox created from a workload template runs with its environment.
                if let Some(workload) = state
                    .templates
                    .get(&(key.0.clone(), request.workload_template.clone()))
                    .and_then(|template| template.spec.as_ref())
                    .and_then(|template| template.workload.as_ref())
                    && let Some(spec) = spec.as_mut()
                {
                    spec.environment.extend(workload.environment.clone());
                }
                if let Some(policy) = spec.as_mut().and_then(|spec| spec.policy.as_mut()) {
                    *policy =
                        openshell_policy::validate_and_canonicalize_sandbox_policy(policy.clone())
                            .map_err(|error| Status::invalid_argument(error.to_string()))?;
                }
                let phase = if state.ready_on_start {
                    p::SandboxPhase::Ready
                } else {
                    p::SandboxPhase::Provisioning
                };
                let sandbox = p::Sandbox {
                    metadata: Some(p::ObjectMeta {
                        // The real gateway assigns every sandbox an ID.
                        id: format!("{}-id", key.1),
                        name: key.1.clone(),
                        workspace: key.0.clone(),
                        annotations: request.annotations.clone(),
                        resource_version: 1,
                        ..Default::default()
                    }),
                    spec,
                    status: Some(phase_status(phase)),
                    created_from_workload_template: (!request.workload_template.is_empty()).then(
                        || p::SandboxWorkloadTemplateProvenance {
                            name: request.workload_template.clone(),
                            ..Default::default()
                        },
                    ),
                    ..Default::default()
                };
                state.sandboxes.insert(key, sandbox.clone());
                state.calls.push(Call::CreateSandbox(request));
                Ok(p::SandboxResponse {
                    sandbox: Some(sandbox),
                    ..Default::default()
                })
            }),
            "GetSandbox" => unary(request, move |request: p::GetSandboxRequest| {
                let state = state.lock().unwrap();
                let key = (workspace(request.workspace_scope.as_ref())?, request.name);
                let sandbox = state
                    .sandboxes
                    .get(&key)
                    .cloned()
                    .ok_or_else(|| Status::not_found("sandbox not found"))?;
                Ok(p::SandboxResponse {
                    sandbox: Some(sandbox),
                    ..Default::default()
                })
            }),
            "ListSandboxes" => unary(request, move |request: p::ListSandboxesRequest| {
                let mut state = state.lock().unwrap();
                let workspace = workspace(request.workspace_scope.as_ref())?;
                if let Some(page) = state.sandbox_pages.remove(&request.page_token) {
                    return Ok(page);
                }
                Ok(p::ListSandboxesResponse {
                    sandboxes: state
                        .sandboxes
                        .iter()
                        .filter(|((sandbox_workspace, _), _)| sandbox_workspace == &workspace)
                        .map(|(_, sandbox)| sandbox.clone())
                        .collect(),
                    next_page_token: String::new(),
                })
            }),
            "UpdateConfig" => unary(request, |_: p::UpdateConfigRequest| {
                Err::<p::UpdateConfigResponse, _>(Status::permission_denied(
                    "scope 'config:write' required",
                ))
            }),
            "StopSandbox" => unary(request, move |request: p::StopSandboxRequest| {
                let mut state = state.lock().unwrap();
                let key = (
                    workspace(request.workspace_scope.as_ref())?,
                    request.name.clone(),
                );
                let sandbox = state
                    .sandboxes
                    .get_mut(&key)
                    .ok_or_else(|| Status::not_found("sandbox not found"))?;
                let status = sandbox.status.get_or_insert_default();
                let phase = p::SandboxPhase::try_from(status.phase).unwrap_or_default();
                let automatic_restart =
                    phase == p::SandboxPhase::Starting && status.restart_count > 0;
                match phase {
                    p::SandboxPhase::Stopped | p::SandboxPhase::Completed => {}
                    p::SandboxPhase::Ready | p::SandboxPhase::Stopping | p::SandboxPhase::Error => {
                        status.phase = p::SandboxPhase::Stopped as i32;
                        status.restart_count = 0;
                    }
                    _ if automatic_restart => {
                        status.phase = p::SandboxPhase::Stopped as i32;
                        status.restart_count = 0;
                    }
                    _ => {
                        return Err(Status::failed_precondition(format!(
                            "sandbox must be Ready, Error, or in an automatic restart to stop (current phase: {phase:?})"
                        )));
                    }
                }
                raise_version(sandbox);
                let sandbox = sandbox.clone();
                state.calls.push(Call::StopSandbox(request));
                Ok(p::SandboxResponse {
                    sandbox: Some(sandbox),
                    ..Default::default()
                })
            }),
            "StartSandbox" => unary(request, move |request: p::StartSandboxRequest| {
                let mut state = state.lock().unwrap();
                let key = (
                    workspace(request.workspace_scope.as_ref())?,
                    request.name.clone(),
                );
                let started = if state.ready_on_start {
                    p::SandboxPhase::Ready
                } else {
                    p::SandboxPhase::Starting
                };
                let sandbox = state
                    .sandboxes
                    .get_mut(&key)
                    .ok_or_else(|| Status::not_found("sandbox not found"))?;
                let status = sandbox.status.get_or_insert_default();
                match p::SandboxPhase::try_from(status.phase).unwrap_or_default() {
                    p::SandboxPhase::Ready => {}
                    p::SandboxPhase::Stopped
                    | p::SandboxPhase::Completed
                    | p::SandboxPhase::Starting
                    | p::SandboxPhase::Error => {
                        status.phase = started as i32;
                        status.main_process_started_time =
                            phase_status(started).main_process_started_time;
                    }
                    phase => {
                        return Err(Status::failed_precondition(format!(
                            "sandbox must be Stopped, Completed or a failed main-process Error to start (current phase: {phase:?})"
                        )));
                    }
                }
                raise_version(sandbox);
                let sandbox = sandbox.clone();
                state.calls.push(Call::StartSandbox(request));
                Ok(p::SandboxResponse {
                    sandbox: Some(sandbox),
                    ..Default::default()
                })
            }),
            "UpdateSandbox" => unary(request, move |request: p::UpdateSandboxRequest| {
                let mut state = state.lock().unwrap();
                let observe = state.observations_before_update > 0;
                if observe {
                    state.observations_before_update -= 1;
                }
                let key = (
                    workspace(request.workspace_scope.as_ref())?,
                    request.name.clone(),
                );
                let sandbox = state
                    .sandboxes
                    .get_mut(&key)
                    .ok_or_else(|| Status::not_found("sandbox not found"))?;
                let phase = sandbox
                    .status
                    .as_ref()
                    .and_then(|status| p::SandboxPhase::try_from(status.phase).ok())
                    .unwrap_or_default();
                if phase != p::SandboxPhase::Stopped {
                    return Err(Status::failed_precondition(format!(
                        "sandbox must be Stopped to update (current phase: {phase:?})"
                    )));
                }
                if observe {
                    raise_version(sandbox);
                }
                let version = sandbox
                    .metadata
                    .as_ref()
                    .map(|metadata| metadata.resource_version)
                    .unwrap_or_default();
                if request.expected_resource_version == 0
                    || request.expected_resource_version != version
                {
                    return Err(Status::aborted("resource version mismatch"));
                }
                let spec = sandbox.spec.get_or_insert_default();
                if let Some(command) = &request.command {
                    spec.command.clone_from(&command.argv);
                }
                if let Some(environment) = &request.environment {
                    spec.environment.clone_from(&environment.values);
                }
                raise_version(sandbox);
                let sandbox = sandbox.clone();
                state.calls.push(Call::UpdateSandbox(request));
                Ok(p::SandboxResponse {
                    sandbox: Some(sandbox),
                    ..Default::default()
                })
            }),
            "DeleteSandbox" => {
                let deletion = state.lock().unwrap().deletion;
                if let Some(after) = deletion {
                    return unary_async(request, move |request: p::DeleteSandboxRequest| {
                        delete_slowly(state, request, after)
                    });
                }
                unary(request, move |request: p::DeleteSandboxRequest| {
                    let mut state = state.lock().unwrap();
                    let key = (
                        workspace(request.workspace_scope.as_ref())?,
                        request.name.clone(),
                    );
                    if state.sandboxes.remove(&key).is_none() && !request.allow_missing {
                        return Err(Status::not_found("sandbox not found"));
                    }
                    state.calls.push(Call::DeleteSandbox(request));
                    Ok(p::DeleteSandboxResponse::default())
                })
            }
            "ConfigureProviderRefresh" => unary(
                request,
                move |request: p::ConfigureProviderRefreshRequest| {
                    let mut state = state.lock().unwrap();
                    let workspace = workspace(request.workspace_scope.as_ref())?;
                    if !state
                        .providers
                        .contains_key(&(workspace.clone(), request.provider.clone()))
                    {
                        return Err(Status::not_found("provider not found"));
                    }
                    state.refresh.insert(
                        (
                            workspace,
                            request.provider.clone(),
                            request.credential_key.clone(),
                        ),
                        request.clone(),
                    );
                    state.calls.push(Call::ConfigureProviderRefresh(request));
                    Ok(p::ConfigureProviderRefreshResponse::default())
                },
            ),
            "RotateProviderCredential" => unary_async(
                request,
                move |request: p::RotateProviderCredentialRequest| async move {
                    let key = (
                        workspace(request.workspace_scope.as_ref())?,
                        request.provider.clone(),
                        request.credential_key.clone(),
                    );
                    let (refresh, token_url) = {
                        let mut state = state.lock().unwrap();
                        state.calls.push(Call::RotateProviderCredential(request));
                        let refresh = state.refresh.get(&key).cloned().ok_or_else(|| {
                            Status::failed_precondition("the credential has no refresh")
                        })?;
                        (refresh, state.token_url.clone())
                    };
                    let rotated = |expires_in: i64| p::RotateProviderCredentialResponse {
                        status: Some(p::ProviderCredentialRefreshStatus {
                            provider: key.1.clone(),
                            credential_key: key.2.clone(),
                            strategy: refresh.strategy,
                            expiration_time: Some(prost_types::Timestamp {
                                seconds: chrono::Utc::now().timestamp() + expires_in,
                                nanos: 0,
                            }),
                            ..Default::default()
                        }),
                    };
                    let token_url = token_url.filter(|_| {
                        refresh.strategy
                            == p::ProviderCredentialRefreshStrategy::Oauth2ClientCredentials as i32
                    });
                    let Some(token_url) = token_url else {
                        return Ok(rotated(300));
                    };
                    let material = &refresh.material;
                    let form = url::form_urlencoded::Serializer::new(String::new())
                        .append_pair("grant_type", "client_credentials")
                        .append_pair("client_id", &material["client_id"])
                        .append_pair("client_secret", &material["client_secret"])
                        .finish();
                    let response = reqwest::Client::new()
                        .post(token_url)
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(form)
                        .send()
                        .await
                        .map_err(|error| Status::unavailable(error.to_string()))?;
                    let status = response.status();
                    let body: serde_json::Value = response
                        .json()
                        .await
                        .map_err(|error| Status::unavailable(error.to_string()))?;
                    if !status.is_success() {
                        return Err(Status::failed_precondition(format!(
                            "the token endpoint answered {status}: {body}"
                        )));
                    }
                    let token = body["access_token"]
                        .as_str()
                        .ok_or_else(|| Status::internal("no access token"))?
                        .to_owned();
                    let expires_in = body["expires_in"].as_i64().unwrap_or_default();
                    let mut state = state.lock().unwrap();
                    let provider = state
                        .providers
                        .get_mut(&(key.0.clone(), key.1.clone()))
                        .ok_or_else(|| Status::not_found("provider not found"))?;
                    provider.credentials.insert(key.2.clone(), token);
                    Ok(rotated(expires_in))
                },
            ),
            "GetWorkspace" => unary(request, move |request: p::GetWorkspaceRequest| {
                let state = state.lock().unwrap();
                if !state.workspaces.contains(&request.name) {
                    return Err(Status::not_found("workspace not found"));
                }
                Ok(p::GetWorkspaceResponse {
                    workspace: Some(p::Workspace {
                        metadata: Some(p::ObjectMeta {
                            name: request.name,
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                })
            }),
            "CreateWorkspace" => unary(request, move |request: p::CreateWorkspaceRequest| {
                let mut state = state.lock().unwrap();
                if !state.workspaces.insert(request.name.clone()) {
                    return Err(Status::already_exists("workspace exists"));
                }
                state.calls.push(Call::CreateWorkspace(request));
                Ok(p::CreateWorkspaceResponse::default())
            }),
            "GetSandboxTemplate" => unary(request, move |request: p::GetSandboxTemplateRequest| {
                let state = state.lock().unwrap();
                let key = (workspace(request.workspace_scope.as_ref())?, request.name);
                let template = state
                    .templates
                    .get(&key)
                    .cloned()
                    .ok_or_else(|| Status::not_found("template not found"))?;
                Ok(p::SandboxTemplateResponse {
                    template: Some(template),
                })
            }),
            "CreateSandboxTemplate" => {
                unary(request, move |request: p::CreateSandboxTemplateRequest| {
                    let mut state = state.lock().unwrap();
                    let mut template = request.template.clone().unwrap_or_default();
                    let name = template
                        .metadata
                        .as_ref()
                        .map(|m| m.name.clone())
                        .unwrap_or_default();
                    let key = (workspace(request.workspace_scope.as_ref())?, name);
                    if state.templates.contains_key(&key) {
                        return Err(Status::already_exists("template exists"));
                    }
                    let metadata = template.metadata.get_or_insert_default();
                    metadata.id = uuid::Uuid::new_v4().to_string();
                    metadata.resource_version = 1;
                    state.templates.insert(key, template.clone());
                    state.calls.push(Call::CreateSandboxTemplate(request));
                    Ok(p::SandboxTemplateResponse {
                        template: Some(template),
                    })
                })
            }
            "DeleteSandboxTemplate" => {
                unary(request, move |request: p::DeleteSandboxTemplateRequest| {
                    let mut state = state.lock().unwrap();
                    let key = (
                        workspace(request.workspace_scope.as_ref())?,
                        request.name.clone(),
                    );
                    if state.templates.remove(&key).is_none() && !request.allow_missing {
                        return Err(Status::not_found("template not found"));
                    }
                    state.calls.push(Call::DeleteSandboxTemplate(request));
                    Ok(p::DeleteSandboxTemplateResponse::default())
                })
            }
            "GetGatewayInfo" => unary(request, |_: p::GetGatewayInfoRequest| {
                Ok(p::GetGatewayInfoResponse {
                    compute_drivers: vec![p::ComputeDriverInfo {
                        name: "kubernetes".into(),
                        capabilities: Some(p::ComputeDriverCapabilities {
                            driver_name: "kubernetes".into(),
                            ..Default::default()
                        }),
                    }],
                    ..Default::default()
                })
            }),
            "GetProvider" => unary(request, move |request: p::GetProviderRequest| {
                let state = state.lock().unwrap();
                let key = (workspace(request.workspace_scope.as_ref())?, request.name);
                let provider = state
                    .providers
                    .get(&key)
                    .cloned()
                    .ok_or_else(|| Status::not_found("provider not found"))?;
                Ok(p::ProviderResponse {
                    provider: Some(provider),
                    ..Default::default()
                })
            }),
            "GetProviderProfile" => unary(request, move |request: p::GetProviderProfileRequest| {
                let state = state.lock().unwrap();
                let profile = state
                    .profiles
                    .get(&request.id)
                    .cloned()
                    .ok_or_else(|| Status::not_found("profile not found"))?;
                Ok(p::ProviderProfileResponse {
                    profile: Some(profile),
                })
            }),
            "ForwardTcp" => Box::pin(async move {
                Grpc::new(ProstCodec::<p::TcpForwardFrame, p::TcpForwardFrame>::default())
                    .streaming(Forward { state }, request)
                    .await
            }),
            other => {
                let status = Status::unimplemented(format!("the fake gateway has no {other}"));
                Box::pin(async move { status.into_http() })
            }
        }
    }
}

/// The workspace a request selects; the factory always names one.
fn workspace(scope: Option<&p::WorkspaceSelector>) -> Result<String, Status> {
    match scope.and_then(|scope| scope.selection.as_ref()) {
        Some(p::workspace_selector::Selection::Workspace(name)) => Ok(name.clone()),
        _ => Err(Status::invalid_argument("a named workspace is required")),
    }
}

type BoxFuture = Pin<Box<dyn Future<Output = http::Response<Body>> + Send>>;

type Frames = Pin<Box<dyn futures::Stream<Item = Result<p::TcpForwardFrame, Status>> + Send>>;

/// A forwarding stream to a sandbox: refused without the sandbox, relayed to the
/// configured address, or accepted and open until the caller ends it.
struct Forward {
    state: Arc<Mutex<State>>,
}
impl tonic::server::StreamingService<p::TcpForwardFrame> for Forward {
    type Response = p::TcpForwardFrame;
    type ResponseStream = Frames;
    type Future =
        Pin<Box<dyn Future<Output = Result<tonic::Response<Frames>, Status>> + Send + 'static>>;
    fn call(
        &mut self,
        request: tonic::Request<tonic::Streaming<p::TcpForwardFrame>>,
    ) -> Self::Future {
        use futures::StreamExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let state = self.state.clone();
        Box::pin(async move {
            let mut frames = request.into_inner();
            let Some(p::TcpForwardFrame {
                payload: Some(p::tcp_forward_frame::Payload::Init(init)),
            }) = frames.message().await?
            else {
                return Err(Status::invalid_argument(
                    "a forwarding stream starts with init",
                ));
            };
            let target = {
                let state = state.lock().unwrap();
                if !state
                    .sandboxes
                    .contains_key(&(init.workspace.clone(), init.sandbox.clone()))
                {
                    return Err(Status::not_found("sandbox not found"));
                }
                let port = match &init.target {
                    Some(p::tcp_forward_init::Target::Tcp(target)) => Some(target.port),
                    _ => None,
                };
                port.and_then(|port| state.forward_ports.get(&port).copied())
                    .or(state.forward_to)
            };
            let Some(target) = target else {
                return Ok(tonic::Response::new(
                    Box::pin(futures::stream::pending()) as Frames
                ));
            };
            let socket = tokio::net::TcpStream::connect(target)
                .await
                .map_err(|error| Status::unavailable(error.to_string()))?;
            let (read, mut write) = socket.into_split();
            tokio::spawn(async move {
                while let Ok(Some(frame)) = frames.message().await {
                    if let Some(p::tcp_forward_frame::Payload::Data(bytes)) = frame.payload
                        && write.write_all(&bytes).await.is_err()
                    {
                        break;
                    }
                }
                let _ = write.shutdown().await;
            });
            let relayed = futures::stream::unfold(read, |mut read| async move {
                let mut buffer = vec![0; 16 * 1024];
                match read.read(&mut buffer).await {
                    Ok(0) | Err(_) => None,
                    Ok(count) => {
                        buffer.truncate(count);
                        let frame = p::TcpForwardFrame {
                            payload: Some(p::tcp_forward_frame::Payload::Data(buffer)),
                        };
                        Some((Ok(frame), read))
                    }
                }
            });
            Ok(tonic::Response::new(relayed.boxed() as Frames))
        })
    }
}

/// Answer one unary request with `handle`.
fn unary<Request, Response, Handle>(request: http::Request<Body>, handle: Handle) -> BoxFuture
where
    Request: prost::Message + Default + Send + 'static,
    Response: prost::Message + Send + 'static,
    Handle: FnOnce(Request) -> Result<Response, Status> + Send + 'static,
{
    struct Once<Handle>(Option<Handle>);
    impl<Request, Response, Handle> UnaryService<Request> for Once<Handle>
    where
        Handle: FnOnce(Request) -> Result<Response, Status>,
    {
        type Response = Response;
        type Future = std::future::Ready<Result<tonic::Response<Response>, Status>>;
        fn call(&mut self, request: tonic::Request<Request>) -> Self::Future {
            let handle = self.0.take().expect("a unary service answers once");
            std::future::ready(handle(request.into_inner()).map(tonic::Response::new))
        }
    }
    Box::pin(async move {
        Grpc::new(ProstCodec::<Response, Request>::default())
            .unary(Once(Some(handle)), request)
            .await
    })
}

/// A delete that marks the sandbox deleting, removes it after `after` in a task of its
/// own, so a request that ends first does not stop it, and answers once it is gone; with
/// no `after`, the sandbox stays deleting and the answer never comes.
fn delete_slowly(
    state: Arc<Mutex<State>>,
    request: p::DeleteSandboxRequest,
    after: Option<std::time::Duration>,
) -> Pin<Box<dyn Future<Output = Result<p::DeleteSandboxResponse, Status>> + Send>> {
    let key = match workspace(request.workspace_scope.as_ref()) {
        Ok(workspace) => (workspace, request.name.clone()),
        Err(status) => return Box::pin(std::future::ready(Err(status))),
    };
    {
        let mut locked = state.lock().unwrap();
        match locked.sandboxes.get_mut(&key) {
            Some(sandbox) => {
                sandbox.status.get_or_insert_default().phase = p::SandboxPhase::Deleting as i32;
            }
            None if request.allow_missing => {}
            None => {
                return Box::pin(std::future::ready(Err(Status::not_found(
                    "sandbox not found",
                ))));
            }
        }
        locked.calls.push(Call::DeleteSandbox(request));
    }
    let Some(after) = after else {
        return Box::pin(std::future::pending());
    };
    let (gone, answer) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        tokio::time::sleep(after).await;
        state.lock().unwrap().sandboxes.remove(&key);
        let _ = gone.send(());
    });
    Box::pin(async move {
        let _ = answer.await;
        Ok(p::DeleteSandboxResponse::default())
    })
}

/// Answer one unary request with `handle`, which may wait.
fn unary_async<Request, Response, Handle, Answer>(
    request: http::Request<Body>,
    handle: Handle,
) -> BoxFuture
where
    Request: prost::Message + Default + Send + 'static,
    Response: prost::Message + Send + 'static,
    Handle: FnOnce(Request) -> Answer + Send + 'static,
    Answer: Future<Output = Result<Response, Status>> + Send + 'static,
{
    struct Once<Handle>(Option<Handle>);
    impl<Request, Response, Handle, Answer> UnaryService<Request> for Once<Handle>
    where
        Response: Send + 'static,
        Handle: FnOnce(Request) -> Answer,
        Answer: Future<Output = Result<Response, Status>> + Send + 'static,
    {
        type Response = Response;
        type Future =
            Pin<Box<dyn Future<Output = Result<tonic::Response<Response>, Status>> + Send>>;
        fn call(&mut self, request: tonic::Request<Request>) -> Self::Future {
            let handle = self.0.take().expect("a unary service answers once");
            let answer = handle(request.into_inner());
            Box::pin(async move { answer.await.map(tonic::Response::new) })
        }
    }
    Box::pin(async move {
        Grpc::new(ProstCodec::<Response, Request>::default())
            .unary(Once(Some(handle)), request)
            .await
    })
}

impl NamedService for Gateway {
    const NAME: &'static str = "openshell.v1.OpenShell";
}

/// The same gateway's `SandboxUpdates` service, which a separate service name routes to.
#[derive(Clone)]
struct Updates(Gateway);

impl NamedService for Updates {
    const NAME: &'static str = "openshell.v1.SandboxUpdates";
}

impl tower::Service<http::Request<Body>> for Updates {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        self.0.poll_ready(context)
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        self.0.call(request)
    }
}

/// Raise the sandbox's resource version, as the real gateway does on every change.
fn raise_version(sandbox: &mut p::Sandbox) {
    sandbox.metadata.get_or_insert_default().resource_version += 1;
}

impl tower::Service<http::Request<Body>> for Gateway {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        let method = request
            .uri()
            .path()
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_owned();
        let hold = if method == "StartSandbox" {
            self.state.lock().unwrap().start_hold.take()
        } else {
            None
        };
        let response = self.handle(&method, request);
        Box::pin(async move {
            let response = response.await;
            if let Some((started, wait)) = hold {
                let _ = started.send(());
                let _ = wait.await;
            }
            Ok(response)
        })
    }
}

/// Fixture starts precede even a registration held while the gateway responds.
fn phase_status(phase: p::SandboxPhase) -> p::SandboxStatus {
    p::SandboxStatus {
        phase: phase as i32,
        main_process_started_time: (phase == p::SandboxPhase::Ready).then_some(
            prost_types::Timestamp {
                seconds: 1,
                nanos: 0,
            },
        ),
        ..Default::default()
    }
}
