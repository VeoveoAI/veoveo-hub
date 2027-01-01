//! Each App's host page and bridge, for the person's browser session.
mod catalog;
use std::{collections::BTreeMap, sync::Arc};

use anyhow::Context as _;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rmcp::model::Resource;
use serde_json::{Map, Value, json};
use veoveo_hub_sdk::{
    HubDiscoveryMetadata, PrincipalKind,
    apps::{AppEntry, AppEntryTarget, app_entry, is_app_resource},
};
use veoveo_types::{InvocationProvenance, PrincipalId};

use super::{
    admission::{self, AppCaller, INTERNAL_ERROR, Method, Refusal, RequestId, ViewRequest},
    csp::AppPolicy,
    listen::{self, ListenLimits, Listens},
    mcp::{Answer, Failure, Listened, PersonMcp},
    origins::AppOrigins,
    pages,
    route::AppView,
};
use crate::{HubCatalog, HubCatalogHandle, HubState, problem::Problem};

/// The largest request a view sends.
const MAX_REQUEST_BYTES: usize = 256 * 1024;
/// How long the bearer of one bridge request lives, at most.
const BEARER_SECONDS: u32 = 60;
/// How long the bearer of one listen lives, at most: the longest a listen's forwarded
/// token lives.
const LISTEN_BEARER_SECONDS: u32 = 15 * 60;

/// The Apps host on the issuer's origin: host pages, the host script and bridges.
#[derive(Clone)]
pub struct AppsService {
    catalog: HubCatalogHandle,
    hub: HubState,
    origins: Arc<AppOrigins>,
    host: HeaderValue,
    mcp: Router,
    limits: ListenLimits,
    listens: Arc<Listens>,
}

/// A registration changes the shared catalog. A branch switch changes only
/// the selecting principal's composition, without advancing that catalog.
struct CompositionChanges {
    publication: tokio::sync::watch::Receiver<u64>,
    selection: tokio::sync::broadcast::Receiver<PrincipalId>,
}

impl CompositionChanges {
    fn new(apps: &AppsService) -> Self {
        Self {
            publication: apps.catalog.subscribe(),
            selection: apps.hub.selection_changes.subscribe(),
        }
    }

    /// One-shot reads cannot publish a page from a superseded selection.
    fn pending(&mut self, principal: &PrincipalId) -> bool {
        use tokio::sync::broadcast::error::TryRecvError;
        loop {
            match self.selection.try_recv() {
                Ok(other) if &other != principal => continue,
                Err(TryRecvError::Empty) => return self.publication.has_changed().unwrap_or(true),
                Ok(_) | Err(_) => return true,
            }
        }
    }

    /// Live views re-admit the caller on a matching hint or a lost notice.
    async fn changed(&mut self, principal: &PrincipalId) {
        loop {
            tokio::select! {
                _ = self.publication.changed() => return,
                hint = self.selection.recv() => match hint {
                    Ok(other) if &other != principal => continue,
                    _ => return,
                },
            }
        }
    }
}

impl AppsService {
    /// The host for the Hub whose `/mcp/{profile}` routes `mcp` serves, with their own
    /// authentication, at the `Host` authority `host`, with live resources bounded by
    /// `limits`.
    pub fn new(
        catalog: HubCatalogHandle,
        hub: HubState,
        origins: AppOrigins,
        host: &str,
        mcp: Router,
        limits: ListenLimits,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            catalog,
            hub,
            origins: Arc::new(origins),
            host: HeaderValue::from_str(host).context("the issuer's host authority")?,
            mcp,
            limits,
            listens: Arc::default(),
        })
    }

    pub fn origins(&self) -> &AppOrigins {
        &self.origins
    }

    /// `GET /apps/host-{digest}.js`, `GET` and `POST /apps/{slug}/{page}`, and `GET /`.
    pub fn router(self) -> Router {
        Router::new()
            .route(
                pages::host_script_path(),
                get(|| async { pages::host_script() }),
            )
            .route(
                pages::home_script_path(),
                get(|| async { pages::home_script() }),
            )
            .route("/apps/{slug}/{*page}", get(open).post(bridge))
            .route(pages::CATALOG, get(catalog::page::open))
            .route(catalog::page::script_path(), get(catalog::page::script))
            .route(catalog::page::style_path(), get(catalog::page::style))
            .route("/catalog/stream", post(catalog::stream))
            .route("/catalog/changes", post(catalog::home_changes))
            .route("/catalog/detail", post(catalog::detail))
            .route("/catalog/contract", post(catalog::contract))
            .route("/catalog/rhai", post(catalog::rhai))
            .route("/catalog/rhai/validate", post(catalog::validate_script))
            .route("/catalog/description", post(catalog::description))
            .route("/", get(home))
            .with_state(self)
    }

    /// The person's MCP client for this session, with a bearer of its refresh family
    /// that lives at most `lifetime` seconds.
    async fn person(
        &self,
        catalog: &HubCatalog,
        config: &crate::control_plane::Computers,
        session: &crate::computers::BrowserSession,
        observation: crate::request_observation::RequestObservation,
        lifetime: u32,
    ) -> anyhow::Result<PersonMcp> {
        let token = family_bearer(&self.hub, catalog, config, session, lifetime).await?;
        Ok(PersonMcp {
            router: self.mcp.clone(),
            host: self.host.clone(),
            profile: config.profile.clone(),
            bearer: HeaderValue::from_str(&format!("Bearer {}", token.access_token))?,
            expires_at: token.expires_at,
            observation,
        })
    }

    /// Display metadata for the trusted pages of an already admitted browser session.
    async fn account(&self, session: &crate::computers::BrowserSession) -> pages::Account {
        let principal = session.principal();
        let tenant = &session.computer().tenant;
        let store = self.hub.hub_store();
        let person = match tokio::time::timeout(
            crate::computers::ADMISSION_READ_TIMEOUT,
            store.people(tenant, std::slice::from_ref(&principal.id)),
        )
        .await
        {
            Ok(Ok(people)) => people.into_iter().next(),
            _ => {
                tracing::warn!("Could not read the signed-in account label");
                None
            }
        };
        let subject = principal.subject.as_str();
        let subject_label = crate::auth::compact_subject_label(subject);
        let name = [
            person.as_ref().map(|row| &row.name),
            Some(session.display_name()),
        ]
        .into_iter()
        .flatten()
        .find(|name| {
            let label = name.as_str();
            label != principal.id.as_str() && label != subject && label != subject_label.as_str()
        })
        .cloned();
        pages::Account {
            name,
            email: person.and_then(|row| row.email),
        }
    }
}

/// An access token of `session`'s refresh family under the Computers profile that lives
/// at most `lifetime` seconds and never past the family.
pub(super) async fn family_bearer(
    hub: &crate::HubState,
    catalog: &HubCatalog,
    config: &crate::control_plane::Computers,
    session: &crate::computers::BrowserSession,
    lifetime: u32,
) -> anyhow::Result<crate::issuance::IssuedAccessToken> {
    let family = hub
        .hub_store()
        .refresh_family(session.family())
        .await?
        .context("the session's refresh family is gone")?;
    let profile = catalog
        .profile(&config.profile)
        .context("the Computers profile is unavailable")?;
    let server = catalog
        .authorization_server(&profile.authorization_server)
        .context("the Computers authorization server is unavailable")?;
    let principal = &family.principal.principal;
    crate::issuance::issue_access_token(
        catalog,
        server,
        &family.protected_resource,
        &principal.subject,
        &family.oauth_client_id,
        PrincipalKind::User,
        Some(principal),
        Some(&family.principal.display_name),
        None,
        crate::issuance::AccessTokenInvocation {
            lifetime: Some(crate::token_profile::TokenLifetime::from_seconds(
                std::num::NonZeroU32::new(lifetime).context("a bearer lives a while")?,
            )),
            not_after: Some(family.expires_at),
            purpose: None,
            extensions: Default::default(),
            session_family: Some(family.id.clone()),
            provenance: InvocationProvenance::Direct {
                initiator: principal.id.clone(),
            },
        },
        principal.id.clone(),
        &family.scopes,
    )
    .await
}

/// A browser's page load: a GET the browser marks as a navigation, of a document when it
/// names the destination.
pub(crate) fn document_navigation(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-mode")
        .is_some_and(|value| value == "navigate")
        && headers
            .get("sec-fetch-dest")
            .is_none_or(|value| value == "document")
}

pub(crate) fn same_origin(headers: &HeaderMap, origin: &str) -> bool {
    let mut values = headers.get_all(header::ORIGIN).iter();
    matches!((values.next(), values.next()), (Some(value), None) if value.as_bytes() == origin.as_bytes())
}

fn sign_in_required() -> Response {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "apps-sign-in-required",
        "Sign-in required",
    )
    .detail("Open the App's page to sign in.")
    .into_response()
}

fn unavailable(error: &dyn std::fmt::Display) -> Response {
    tracing::warn!(%error, "App host unavailable");
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "apps-unavailable",
        "Apps unavailable",
    )
    .into_response()
}

/// `GET /apps/{slug}/{page}`: the App's host page, once the App is in the catalog the
/// person sees and its declared policy is admitted.
async fn open(State(apps): State<AppsService>, request: Request) -> Response {
    let Some(observation) = request_observation(&request) else {
        return unavailable(&"the request carries no correlation");
    };
    let Some(view) = AppView::from_path(request.uri().path()) else {
        return pages::message(
            StatusCode::NOT_FOUND,
            "No App here",
            "This address names no App.",
        );
    };
    let mut changes = CompositionChanges::new(&apps);
    let catalog = apps.catalog.current();
    if catalog
        .runtime
        .as_ref()
        .and_then(|runtime| runtime.computers.as_ref())
        .is_none()
    {
        return pages::message(
            StatusCode::NOT_FOUND,
            "No App here",
            "This installation signs no one in to Apps.",
        );
    }
    let headers = request.headers();
    let (config, session) = match crate::computers::app_session(&apps.hub, &catalog, headers).await
    {
        Ok(Some(admitted)) => admitted,
        Ok(None) if document_navigation(headers) => {
            return sign_in_at_app(request.uri());
        }
        Ok(None) => return sign_in_required(),
        Err(error) => return unavailable(&error),
    };
    let person = match apps
        .person(
            &catalog,
            &config,
            &session,
            observation.clone(),
            BEARER_SECONDS,
        )
        .await
    {
        Ok(person) => person,
        Err(error) => return unavailable(&error),
    };
    let (resources, failures) = match person.list::<Resource>("resources/list", "resources").await {
        Ok(resources) => resources,
        Err(Failure::Unauthenticated) => {
            return sign_in_at_app(request.uri());
        }
        Err(error) => return unavailable(&error),
    };
    if changes.pending(&session.principal().id) {
        return pages::retry_entry();
    }
    let Ok(app) = admission::find_app(&view, &resources) else {
        if failures
            .failures
            .iter()
            .any(|failure| &failure.server == view.server())
        {
            return pages::retry_entry();
        }
        return pages::message(
            StatusCode::NOT_FOUND,
            "App not available",
            &format!(
                "{} is not an App you can open now: you have no access to it, or its server is not serving.",
                view.uri()
            ),
        );
    };
    let policy = match AppPolicy::admit(app, view.server(), &apps.origins) {
        Ok(policy) => policy,
        Err(error) => {
            tracing::info!(app = view.uri(), %error, "App refused for its declared policy");
            return pages::message(StatusCode::BAD_GATEWAY, "App refused", &error.to_string());
        }
    };
    let app_origin = registered_origin(&catalog, &apps.origins, &view);
    match direct_entry(app, app_origin.as_deref()) {
        Ok(Some(root)) => return direct_redirect(request.uri(), &root),
        Ok(None) => {}
        Err(()) => {
            return pages::message(
                StatusCode::BAD_GATEWAY,
                "App refused",
                "The App's full-page entry is unavailable.",
            );
        }
    }
    let title = app.title.as_deref().unwrap_or(&app.name);
    let destinations = destinations(&catalog, &apps.origins, &resources);
    let account = apps.account(&session).await;
    if changes.pending(&session.principal().id) {
        return pages::retry_entry();
    }
    pages::host_page(
        &view,
        title,
        &policy,
        &apps.origins,
        app_origin,
        &destinations,
        &account,
    )
}

fn registered_origin(catalog: &HubCatalog, origins: &AppOrigins, view: &AppView) -> Option<String> {
    super::server_origin::declares_origin(catalog, view.server())
        .then(|| origins.app_origin(view.server()))
}

fn direct_entry(app: &Resource, origin: Option<&str>) -> Result<Option<String>, ()> {
    match app_entry(app.meta.as_ref()).map_err(|_| ())? {
        None => Ok(None),
        Some(AppEntry {
            target: AppEntryTarget::AppOrigin,
        }) => origin.map(|origin| Some(format!("{origin}/"))).ok_or(()),
    }
}

/// Only exact, unambiguous, policy-admitted App paths enter the host page.
fn destinations(
    catalog: &HubCatalog,
    origins: &AppOrigins,
    resources: &[Resource],
) -> BTreeMap<String, String> {
    let mut candidates = BTreeMap::new();
    for resource in resources
        .iter()
        .filter(|resource| is_app_resource(resource))
    {
        if let Some(view) = AppView::from_uri(&resource.uri) {
            candidates
                .entry(view.path())
                .and_modify(|entry| *entry = None)
                .or_insert(Some((view, resource)));
        }
    }
    candidates
        .into_iter()
        .filter_map(|(path, candidate)| {
            let (view, resource) = candidate?;
            AppPolicy::admit(resource, view.server(), origins).ok()?;
            let origin = registered_origin(catalog, origins, &view);
            let target = direct_entry(resource, origin.as_deref()).ok()??;
            Some((path, target))
        })
        .collect()
}

fn direct_redirect(uri: &axum::http::Uri, root: &str) -> Response {
    let Some((_, query)) = uri
        .path_and_query()
        .and_then(|target| AppView::entry_location(target.as_str()))
    else {
        return pages::message(
            StatusCode::BAD_REQUEST,
            "Invalid App location",
            "The App query is invalid or too long.",
        );
    };
    let suffix = if query.is_empty() {
        "/".to_owned()
    } else {
        format!("/?{query}")
    };
    if !super::server_origin::return_path(&suffix) {
        return pages::message(
            StatusCode::BAD_REQUEST,
            "Invalid App location",
            "The App query is invalid or too long.",
        );
    }
    let target = if query.is_empty() {
        root.to_owned()
    } else {
        format!("{root}?{query}")
    };
    let Ok(value) = HeaderValue::from_str(&target) else {
        return pages::message(
            StatusCode::BAD_REQUEST,
            "Invalid App location",
            "The App query is invalid.",
        );
    };
    pages::private(
        (StatusCode::SEE_OTHER, [(header::LOCATION, value)]).into_response(),
        "default-src 'none'; frame-ancestors 'none'",
    )
}

fn sign_in_at_app(uri: &axum::http::Uri) -> Response {
    let location = uri
        .path_and_query()
        .and_then(|target| AppView::return_location(target.as_str()));
    let Some(location) = location else {
        return pages::message(
            StatusCode::BAD_REQUEST,
            "Invalid App location",
            "The App address could not be kept through sign-in.",
        );
    };
    crate::computers::sign_in_for_entry(&location).unwrap_or_else(|error| unavailable(&error))
}

/// `GET /`: the way in, a page of the Apps the person sees now under their own selection.
async fn home(State(apps): State<AppsService>, request: Request) -> Response {
    let Some(observation) = request_observation(&request) else {
        return unavailable(&"the request carries no correlation");
    };
    let mut changes = CompositionChanges::new(&apps);
    let catalog = apps.catalog.current();
    if catalog
        .runtime
        .as_ref()
        .and_then(|runtime| runtime.computers.as_ref())
        .is_none()
    {
        return pages::message(
            StatusCode::NOT_FOUND,
            "Nothing here",
            "This installation signs no one in to Apps.",
        );
    }
    let headers = request.headers();
    let (config, session) = match crate::computers::app_session(&apps.hub, &catalog, headers).await
    {
        Ok(Some(admitted)) => admitted,
        Ok(None) if document_navigation(headers) => {
            return crate::computers::sign_in_for_entry(pages::HOME)
                .unwrap_or_else(|error| unavailable(&error));
        }
        Ok(None) => return sign_in_required(),
        Err(error) => return unavailable(&error),
    };
    let person = match apps
        .person(&catalog, &config, &session, observation, BEARER_SECONDS)
        .await
    {
        Ok(person) => person,
        Err(error) => return unavailable(&error),
    };
    let (resources, failures) = match person.list::<Resource>("resources/list", "resources").await {
        Ok(resources) => resources,
        Err(Failure::Unauthenticated) => {
            return crate::computers::sign_in_for_entry(pages::HOME)
                .unwrap_or_else(|error| unavailable(&error));
        }
        Err(error) => return unavailable(&error),
    };
    let destinations = destinations(&catalog, &apps.origins, &resources);
    let account = apps.account(&session).await;
    if changes.pending(&session.principal().id) {
        return pages::home_page(&[], &BTreeMap::new(), &account, true);
    }
    pages::home_page(&resources, &destinations, &account, !failures.is_empty())
}

fn response(id: &RequestId, answer: Answer) -> Response {
    let body = match answer {
        Answer::Result(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Answer::Error(error) => json!({"jsonrpc": "2.0", "id": id, "error": error}),
    };
    let mut response = Json(body).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response
}

fn error(code: i64, message: impl Into<String>) -> Answer {
    Answer::Error(json!({"code": code, "message": message.into()}))
}

/// `POST /apps/{slug}/{page}`: one JSON-RPC request of the App's view, admitted from its
/// App's address and run through the Hub's MCP endpoint as the person.
async fn bridge(State(apps): State<AppsService>, request: Request) -> Response {
    let Some(observation) = request_observation(&request) else {
        return unavailable(&"the request carries no correlation");
    };
    let Some(view) = AppView::from_path(request.uri().path()) else {
        return Problem::not_found().into_response();
    };
    if !same_origin(request.headers(), apps.origins.host()) {
        return Problem::new(
            StatusCode::FORBIDDEN,
            "apps-origin-refused",
            "Origin refused",
        )
        .detail("An App's bridge answers only its host page's origin.")
        .into_response();
    }
    let snapshot = apps.catalog.snapshot();
    let catalog = snapshot.catalog().clone();
    let (config, session) =
        match crate::computers::app_session(&apps.hub, &catalog, request.headers()).await {
            Ok(Some(admitted)) => admitted,
            Ok(None) => return sign_in_required(),
            Err(error) => return unavailable(&error),
        };
    // An open listen reads the session again from these cookies alone.
    let mut cookies = HeaderMap::new();
    for value in request.headers().get_all(header::COOKIE) {
        cookies.append(header::COOKIE, value.clone());
    }
    let bytes = match axum::body::to_bytes(request.into_body(), MAX_REQUEST_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return Problem::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "apps-request-too-large",
                "Request too large",
            )
            .into_response();
        }
    };
    let Ok(view_request) = serde_json::from_slice::<ViewRequest>(&bytes) else {
        return Problem::new(
            StatusCode::BAD_REQUEST,
            "apps-request-invalid",
            "Invalid request",
        )
        .detail("The body is not one JSON-RPC 2.0 request.")
        .into_response();
    };
    let id = view_request.id.clone();
    let method = Method::parse(&view_request.method);
    if method == Some(Method::SubscriptionsListen) {
        let session = Admitted {
            catalog,
            config,
            session,
            cookies,
        };
        return listen(&apps, &view, view_request, session, observation).await;
    }
    let person = match apps
        .person(
            &catalog,
            &config,
            &session,
            observation.clone(),
            BEARER_SECONDS,
        )
        .await
    {
        Ok(person) => person,
        Err(error) => return unavailable(&error),
    };
    // A list or a read can be discarded. A tool or Task may already have
    // taken effect, so always return its receipt to the caller.
    let mut changes = matches!(method, Some(Method::ResourcesList | Method::ResourcesRead))
        .then(|| CompositionChanges::new(&apps));
    match serve(&view, &person, view_request).await {
        Ok(_)
            if changes.as_mut().is_some_and(|events| {
                events.pending(&session.principal().id)
                    || snapshot.generation() != apps.catalog.snapshot().generation()
            }) =>
        {
            response(
                &id,
                error(INTERNAL_ERROR, "The catalog changed. Refresh the view."),
            )
        }
        Ok(answer) => response(&id, answer),
        Err(Failure::Unauthenticated) => sign_in_required(),
        Err(Failure::Unavailable(cause)) => {
            tracing::warn!(app = view.uri(), %cause, "App request unavailable");
            response(
                &id,
                error(INTERNAL_ERROR, "The Hub could not complete this request."),
            )
        }
    }
}

/// The browser session a bridge request was admitted with.
struct Admitted {
    catalog: Arc<HubCatalog>,
    config: Arc<crate::control_plane::Computers>,
    session: crate::computers::BrowserSession,
    /// The request's cookies, from which an open listen reads the session again.
    cookies: HeaderMap,
}

/// A view's `subscriptions/listen`: admitted for its own server's resources, within the
/// session's ceiling, sent as the person with the view's own `id`, and answered with the
/// endpoint's event stream, relayed unchanged.
async fn listen(
    apps: &AppsService,
    view: &AppView,
    request: ViewRequest,
    admitted: Admitted,
    observation: crate::request_observation::RequestObservation,
) -> Response {
    let Admitted {
        catalog,
        config,
        session,
        cookies,
    } = admitted;
    let id = request.id;
    let params = request.params.unwrap_or_default();
    let unanswered = |cause: String| {
        tracing::warn!(app = view.uri(), %cause, "App listen unavailable");
        response(
            &id,
            error(INTERNAL_ERROR, "The Hub could not complete this request."),
        )
    };
    if let Err(refusal) = admission::admit_listen(view, &params) {
        tracing::info!(app = view.uri(), method = "subscriptions/listen", %refusal, "App request refused");
        return response(&id, error(refusal.code(), refusal.to_string()));
    }
    let Some(permit) = apps
        .listens
        .acquire(session.family(), apps.limits.per_session)
    else {
        tracing::info!(
            app = view.uri(),
            limit = apps.limits.per_session.get(),
            "App listen refused at the session's ceiling"
        );
        return Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "apps-listen-limit",
            "Too many live listens",
        )
        .detail(format!(
            "This browser session holds {} open listens, the most it may.",
            apps.limits.per_session
        ))
        .into_response();
    };
    let wire_id = match serde_json::to_value(&id) {
        Ok(wire_id) => wire_id,
        Err(cause) => return unanswered(cause.to_string()),
    };
    // A listen's bearer lives as long as a listen's forwarded token.
    let person = match apps
        .person(
            &catalog,
            &config,
            &session,
            observation,
            LISTEN_BEARER_SECONDS,
        )
        .await
    {
        Ok(person) => person,
        Err(error) => return unavailable(&error),
    };
    match person.listen(&wire_id, params).await {
        Ok(Listened::Answer(answer)) => response(&id, answer),
        Ok(Listened::Stream(body)) => {
            let hub = apps.hub.clone();
            let handle = apps.catalog.clone();
            let family = session.family().clone();
            let cookies = Arc::new(cookies);
            listen::relay(listen::Relay {
                id: wire_id,
                app: view.uri().to_owned(),
                body,
                permit,
                expires_at: person.expires_at,
                recheck: apps.limits.recheck,
                admitted: Arc::new(move || {
                    let (hub, handle, family, cookies) =
                        (hub.clone(), handle.clone(), family.clone(), cookies.clone());
                    Box::pin(async move {
                        matches!(
                            tokio::time::timeout(
                                crate::computers::ADMISSION_READ_TIMEOUT,
                                crate::computers::app_session(&hub, &handle.current(), &cookies),
                            )
                            .await,
                            Ok(Ok(Some((_, session)))) if session.family() == &family
                        )
                    })
                }),
            })
        }
        Err(Failure::Unauthenticated) => sign_in_required(),
        Err(Failure::Unavailable(cause)) => unanswered(cause),
    }
}

/// Admit one view request and send it as the person, or answer it. Nothing here reads
/// the catalog to admit a request: what a request may reach follows from the App's
/// address, and the person's authority fails the call as it fails any client's.
async fn serve(
    view: &AppView,
    person: &PersonMcp,
    request: ViewRequest,
) -> Result<Answer, Failure> {
    let Some(method) = Method::parse(&request.method) else {
        let refusal = Refusal::Method(request.method);
        return Ok(error(refusal.code(), refusal.to_string()));
    };
    let mut params = request.params.unwrap_or_default();
    let admitted = match method {
        Method::Ping => return Ok(Answer::Result(Value::Object(Map::new()))),
        // The host lists the catalog it reads here, every page of it, so the answer names
        // no cursor and its request reaches no server again.
        Method::ResourcesList => {
            let (resources, mut failures) = person
                .list::<Resource>("resources/list", "resources")
                .await?;
            let listed: Vec<&Resource> = admission::listed(view, &resources).collect();
            failures
                .failures
                .retain(|failure| &failure.server == view.server());
            let mut result = json!({ "resources": listed });
            if let Some(meta) = failures.into_meta() {
                result["_meta"] = json!(meta);
            }
            return Ok(Answer::Result(result));
        }
        Method::ToolsCall => admission::name_tool(view, &mut params),
        Method::ResourcesRead => admission::admit_read(view, &params),
        Method::TasksGet | Method::TasksUpdate | Method::TasksCancel => {
            admission::admit_task(&params)
        }
        // The bridge answers a listen with its stream before it comes here.
        Method::SubscriptionsListen => Err(Refusal::Listen),
    };
    if let Err(refusal) = admitted {
        tracing::info!(app = view.uri(), method = method.name(), %refusal, "App request refused");
        return Ok(error(refusal.code(), refusal.to_string()));
    }
    let caller = (method == Method::ToolsCall).then(|| AppCaller::new(view));
    person.request(method.name(), params, caller).await
}

/// The correlation the Hub's request observation gave this browser request; the
/// in-process MCP request carries it, so its records name the browser request.
fn request_observation(
    request: &Request,
) -> Option<crate::request_observation::RequestObservation> {
    request
        .extensions()
        .get::<crate::request_observation::RequestObservation>()
        .cloned()
}
