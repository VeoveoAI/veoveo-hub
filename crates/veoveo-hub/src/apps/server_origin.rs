//! A server's own app origin, `{slug}.{apps domain}`, for a full web application. The
//! Apps listener tells it apart by `X-Forwarded-Host`, which the installation's tunnel sets
//! from the name the browser asked for. A person signs in through the issuer, which hands
//! the browser a single-use code bound to state the app origin set in it; the code opens a
//! session in a host-only cookie of the app origin. Each request then reaches the server's
//! authenticated routes on the instance the person selected, with a forwarded token, after
//! the session's family is admitted again and the server's `app_origin` requirement allows
//! the person. A program acting for a person is admitted by a profile's bearer instead. A
//! WebSocket is joined to the server's byte for byte, and it and any answer still streaming
//! admit their person again every few seconds, ending when they are no longer admitted.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, TimeDelta, Utc};
use futures::{Stream, StreamExt as _};
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;
use veoveo_hub_sdk::{HubInternalTokenIssuer, HubProfileId, HubRefreshFamilyId};
use veoveo_types::{DeploymentId, ServerSlug, Sha256Digest};

use super::{bridge, origins::AppOrigins, pages};
use crate::{
    AuthenticatedSubject, HubCatalogHandle, HubState, HubUpstreamHttpClientPool,
    contract::HubAction,
    control_plane::{PolicyEffect, PolicyTarget, TraceId},
    http::ProfileAuthState,
    problem::Problem,
};

/// The session cookie on an app origin.
pub const SESSION_COOKIE: &str = "__Host-veoveo-app";
/// The state an app origin sets in the browser before it sends it to the issuer.
pub const STATE_COOKIE: &str = "__Host-veoveo-app-state";
/// The one path on every app origin that the Hub answers itself: a code's redemption.
pub const SESSION_PATH: &str = "/_veoveo/session";
/// Where on the issuer a person enters a server's app origin.
pub const ENTRY_PATH: &str = "/app-origins";
const CODE_SECONDS: i64 = 60;
const STATE_SECONDS: i64 = 600;
/// A forwarded token and the access token behind it live one request.
const BEARER_SECONDS: u32 = 60;

/// The bounds of what stays open on app origins.
#[derive(Debug, Clone, Copy)]
pub struct OriginLimits {
    /// The most WebSockets open at once to one server. Each holds one of the server's 64
    /// forwards while it is open, so the rest stay for its requests.
    pub websockets: usize,
    /// How often an open WebSocket, or an answer still streaming, admits its person again.
    pub recheck: Duration,
}

impl Default for OriginLimits {
    fn default() -> Self {
        Self {
            websockets: 32,
            recheck: crate::computers::STREAM_ADMISSION_INTERVAL,
        }
    }
}
pub(super) const MAX_RETURN_PATH: usize = 2048;

/// A random 256-bit value in hex, the shape of every Hub browser cookie value.
fn opaque() -> anyhow::Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| anyhow::anyhow!("random source: {error}"))?;
    Ok(hex::encode(bytes))
}

fn digest(value: &str) -> Sha256Digest {
    Sha256Digest::from_bytes(Sha256::digest(value.as_bytes()).into())
}

#[cfg(test)]
pub(super) fn tests_digest(value: &str) -> String {
    digest(value).as_str().to_owned()
}

fn opaque_value(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The one value of the request's cookie `name`; a duplicated or malformed one is none.
fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found = None;
    for value in headers.get_all(header::COOKIE) {
        for item in value.to_str().ok()?.split(';') {
            if let Some((key, value)) = item.trim().split_once('=')
                && key == name
            {
                if found.is_some() || !opaque_value(value) {
                    return None;
                }
                found = Some(value.to_owned());
            }
        }
    }
    found
}

fn set_cookie(name: &str, value: &str, age: i64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Max-Age={age}; Secure; HttpOnly; SameSite=Lax"
    ))
    .expect("a cookie of hex and fixed attributes")
}

fn private(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

fn see_other(location: &str) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    match HeaderValue::from_str(location) {
        Ok(location) => {
            response.headers_mut().insert(header::LOCATION, location);
            private(response)
        }
        Err(_) => Problem::internal().into_response(),
    }
}

/// A path on an app origin to return to: absolute, at most 2 KiB, with no scheme-relative
/// start, backslash or control character, so it never names another origin.
pub fn return_path(value: &str) -> bool {
    value.starts_with('/')
        && !value.starts_with("//")
        && value.len() <= MAX_RETURN_PATH
        && !value.contains('\\')
        && !value.bytes().any(|byte| byte.is_ascii_control())
}

/// The issuer's entry for `server`'s app origin, returning to `path` there for the browser
/// holding `state`.
fn entry_url(issuer: &str, server: &ServerSlug, path: &str, state: &Sha256Digest) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("path", path)
        .append_pair("state", state.as_str())
        .finish();
    format!("{issuer}{ENTRY_PATH}/{server}?{query}")
}

/// An entry the sign-in may return to: `/app-origins/{slug}?path=…&state=…` with a server
/// slug, a return path and a state digest, re-spelled canonically.
pub fn entry_from_path(value: &str) -> Option<String> {
    let url = url::Url::parse(&format!("https://entry.invalid{value}")).ok()?;
    let server = url.path().strip_prefix(&format!("{ENTRY_PATH}/"))?;
    let server = ServerSlug::parse(server).ok()?;
    let (path, state) = entry_query(url.query()?)?;
    Some(entry_url("", &server, &path, &state))
}

/// The return path and state of an entry's query, each exactly once.
fn entry_query(query: &str) -> Option<(String, Sha256Digest)> {
    let mut path = None;
    let mut state = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let slot = match key.as_ref() {
            "path" => &mut path,
            "state" => &mut state,
            _ => return None,
        };
        if slot.replace(value.into_owned()).is_some() {
            return None;
        }
    }
    let path = path.filter(|path| return_path(path))?;
    let state = Sha256Digest::parse(state?).ok()?;
    Some((path, state))
}

/// The page of a refusal on an app origin or its entry.
fn refused(status: StatusCode, title: &str, text: &str) -> Response {
    private(pages::message(status, title, text))
}

fn unavailable(error: &dyn std::fmt::Display) -> Response {
    tracing::warn!(%error, "app origin unavailable");
    refused(
        StatusCode::SERVICE_UNAVAILABLE,
        "App unavailable",
        "This app cannot be opened now. Try again in a moment.",
    )
}

/// Whether any registration of `server` declares an app origin.
pub(super) fn declares_origin(catalog: &crate::HubCatalog, server: &ServerSlug) -> bool {
    catalog.registrations().iter().any(|registered| {
        &registered.slug == server
            && registered
                .surfaces
                .as_ref()
                .is_some_and(|surfaces| surfaces.app_origin)
    })
}

fn trace_id() -> TraceId {
    TraceId::parse(uuid::Uuid::now_v7().to_string()).expect("a UUID is a trace")
}

/// The app origins of every server that declares one, behind the Apps listener.
#[derive(Clone)]
pub struct ServerOrigins {
    catalog: HubCatalogHandle,
    hub: HubState,
    origins: Arc<AppOrigins>,
    auth: ProfileAuthState,
    issuer: HubInternalTokenIssuer,
    upstream: HubUpstreamHttpClientPool,
    /// The issuer's origin, where a person signs in.
    host: String,
    limits: OriginLimits,
    /// The WebSockets open to each server.
    websockets: Arc<Mutex<HashMap<ServerSlug, Arc<Semaphore>>>>,
}

impl ServerOrigins {
    pub fn new(
        catalog: HubCatalogHandle,
        hub: HubState,
        origins: AppOrigins,
        auth: ProfileAuthState,
        issuer: HubInternalTokenIssuer,
        upstream: HubUpstreamHttpClientPool,
    ) -> Self {
        Self {
            catalog,
            hub,
            host: origins.host().to_owned(),
            origins: Arc::new(origins),
            auth,
            issuer,
            upstream,
            limits: OriginLimits::default(),
            websockets: Arc::default(),
        }
    }

    /// These origins under other bounds, as tests set them.
    pub fn with_limits(mut self, limits: OriginLimits) -> Self {
        self.limits = limits;
        self
    }

    /// A place for one more WebSocket to `server`, or none while it holds its limit.
    fn websocket_permit(&self, server: &ServerSlug) -> Option<OwnedSemaphorePermit> {
        let semaphore = self
            .websockets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(server.clone())
            .or_insert_with(|| Arc::new(Semaphore::new(self.limits.websockets)))
            .clone();
        semaphore.try_acquire_owned().ok()
    }

    /// Whether a request names exactly `server`'s app origin as its one `Origin`.
    fn sent_from_origin(&self, server: &ServerSlug, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(header::ORIGIN).iter();
        match (values.next(), values.next()) {
            (Some(value), None) => value.as_bytes() == self.origins.app_origin(server).as_bytes(),
            _ => false,
        }
    }

    /// `GET /app-origins/{slug}` on the issuer, where a person enters a server's app origin.
    pub fn entry_router(self) -> Router {
        Router::new()
            .route(
                &format!("{ENTRY_PATH}/{{slug}}"),
                axum::routing::get(
                    |State(origins): State<ServerOrigins>, uri: Uri, headers: HeaderMap| async move {
                        origins.enter(&uri, &headers).await
                    },
                ),
            )
            .with_state(self)
    }

    /// `GET /app-origins/{slug}?path=…&state=…` on the issuer: the person enters `slug`'s
    /// app origin. Signed in and allowed by the server's `app_origin` requirement, as a
    /// request on the origin is, they get a code for the browser holding `state`, redeemed
    /// at the app origin's [`SESSION_PATH`].
    async fn enter(&self, uri: &Uri, headers: &HeaderMap) -> Response {
        let not_here = || {
            refused(
                StatusCode::NOT_FOUND,
                "No app here",
                "This address names no app.",
            )
        };
        let origins = &self.origins;
        let Some(server) = uri
            .path()
            .strip_prefix(&format!("{ENTRY_PATH}/"))
            .and_then(|slug| ServerSlug::parse(slug).ok())
            .filter(|server| origins.app_server(&origins.app_origin(server)).is_some())
        else {
            return not_here();
        };
        let Some((return_to, state)) = uri.query().and_then(entry_query) else {
            return not_here();
        };
        let catalog = self.catalog.current();
        if catalog
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.computers.as_ref())
            .is_none()
        {
            return refused(
                StatusCode::NOT_FOUND,
                "No app here",
                "This installation signs no one in to apps.",
            );
        }
        let (config, session) =
            match crate::computers::app_session(&self.hub, &catalog, headers).await {
                Ok(Some(admitted)) => admitted,
                Ok(None) if bridge::document_navigation(headers) => {
                    let entry = entry_url("", &server, &return_to, &state);
                    return crate::computers::sign_in_for_entry(&entry)
                        .unwrap_or_else(|error| unavailable(&error));
                }
                Ok(None) => {
                    return private(
                        Problem::new(
                            StatusCode::UNAUTHORIZED,
                            "apps-sign-in-required",
                            "Sign-in required",
                        )
                        .into_response(),
                    );
                }
                Err(error) => return unavailable(&error),
            };
        if !declares_origin(&catalog, &server) {
            return not_here();
        }
        let request = Request::get("/")
            .body(Body::empty())
            .expect("a fixed request");
        let decided = self
            .as_person(
                &catalog,
                &config,
                &session,
                &server,
                request,
                Admission::Decide,
                None,
            )
            .await;
        if decided.status() != StatusCode::NO_CONTENT {
            return decided;
        }
        let code = match opaque() {
            Ok(code) => code,
            Err(error) => return unavailable(&error),
        };
        if let Err(error) = self
            .hub
            .hub_store()
            .insert_app_origin_code(
                &digest(&code),
                &state,
                &server,
                &session.computer().id,
                session.family(),
                &return_to,
                Utc::now() + TimeDelta::seconds(CODE_SECONDS),
            )
            .await
        {
            return unavailable(&error);
        }
        see_other(&format!(
            "{}{SESSION_PATH}?code={code}",
            origins.app_origin(&server)
        ))
    }

    /// Run `request` as the person of `session`: a bearer of the session's family passes
    /// the Hub's own profile authentication in process, as an MCP request's does, and the
    /// authenticated subject is admitted to `server`'s app origin, then, with
    /// [`Admission::Forward`], forwarded to the instance it selected. [`Admission::Decide`]
    /// answers 204 once admitted. `digest`, the session cookie's, admits an answer that
    /// stays open again while it does.
    #[allow(clippy::too_many_arguments)]
    async fn as_person(
        &self,
        catalog: &crate::HubCatalog,
        config: &crate::control_plane::Computers,
        session: &crate::computers::BrowserSession,
        server: &ServerSlug,
        request: Request,
        admission: Admission,
        digest: Option<Sha256Digest>,
    ) -> Response {
        let token = match bridge::family_bearer(&self.hub, catalog, config, session, BEARER_SECONDS)
            .await
        {
            Ok(token) => token,
            Err(error) => return unavailable(&error),
        };
        let (mut parts, body) = request.into_parts();
        match HeaderValue::from_str(&format!("Bearer {}", token.access_token)) {
            Ok(bearer) => parts.headers.insert(header::AUTHORIZATION, bearer),
            Err(error) => return unavailable(&error),
        };
        let credential = digest.map(|digest| Credential::Session {
            digest,
            family: session.family().clone(),
            expires_at: session.expires_at(),
        });
        self.admit(
            config.profile.clone(),
            server,
            admission,
            credential,
            Request::from_parts(parts, body),
        )
        .await
    }

    /// A request without a session that carries a bearer: admitted by that token alone,
    /// through the profile its audience names.
    async fn as_bearer(
        &self,
        catalog: &crate::HubCatalog,
        server: &ServerSlug,
        request: Request,
    ) -> Response {
        let Some(profile) = bearer_profile(catalog, request.headers()) else {
            return private(
                Problem::new(
                    StatusCode::UNAUTHORIZED,
                    "app-origin-bearer-refused",
                    "Bearer refused",
                )
                .detail("The token is for no profile of this installation.")
                .into_response(),
            );
        };
        self.admit(
            profile,
            server,
            Admission::Forward,
            Some(Credential::Bearer),
            request,
        )
        .await
    }

    /// `request`, which carries a bearer of `profile`, through that profile's own
    /// authentication in process, then admitted to `server`'s app origin as its subject.
    async fn admit(
        &self,
        profile: HubProfileId,
        server: &ServerSlug,
        admission: Admission,
        credential: Option<Credential>,
        request: Request,
    ) -> Response {
        let auth = self.auth.clone();
        let forward = Forward {
            origins: self.clone(),
            server: server.clone(),
            profile: profile.clone(),
            admission,
            credential,
        };
        Router::new()
            .fallback(forwarded)
            .with_state(forward)
            .layer(axum::middleware::from_fn(move |request, next| {
                let auth = auth.clone();
                let profile = profile.clone();
                async move {
                    crate::http::authenticate_for_profile(&auth, &profile, request, next).await
                }
            }))
            .oneshot(request)
            .await
            .unwrap_or_else(|never| match never {})
    }

    /// `request` as the person of `session`, on the content route of the instance of `server`
    /// they selected. The server decides each read from the forwarded token, so no policy of
    /// the Hub's stands between them.
    pub(crate) async fn content_request(
        &self,
        catalog: &crate::HubCatalog,
        session: &crate::computers::BrowserSession,
        server: &ServerSlug,
        request: Request,
    ) -> Response {
        let Some(config) = catalog
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.computers.as_ref())
            .map(|computers| computers.config().clone())
        else {
            return Problem::not_found().into_response();
        };
        self.as_person(
            catalog,
            &config,
            session,
            server,
            request,
            Admission::Content,
            None,
        )
        .await
    }

    /// The server whose app origin a request names in `X-Forwarded-Host`: exactly one
    /// value, the `{slug}.{apps domain}` with the installation's port of a server whose
    /// registration declares an app origin.
    pub fn server(&self, headers: &HeaderMap) -> Option<ServerSlug> {
        let mut values = headers.get_all("x-forwarded-host").iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return None;
        };
        let host = value.to_str().ok()?.to_ascii_lowercase();
        let scheme = self.origins.sandbox().split_once("://")?.0;
        self.origins
            .app_server(&format!("{scheme}://{host}"))
            .filter(|server| declares_origin(&self.catalog.current(), server))
    }

    /// One request on `server`'s app origin.
    pub async fn serve(&self, server: ServerSlug, request: Request) -> Response {
        if request.uri().path() == SESSION_PATH {
            let (parts, _) = request.into_parts();
            return self
                .redeem(&server, &parts.method, &parts.uri, &parts.headers)
                .await;
        }
        let catalog = self.catalog.current();
        let Some(config) = catalog
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.computers.as_ref())
            .map(|computers| computers.config().clone())
        else {
            return refused(
                StatusCode::NOT_FOUND,
                "No app here",
                "This installation signs no one in to apps.",
            );
        };
        if upgrade_beyond_websocket(request.headers()) {
            return Problem::new(
                StatusCode::NOT_IMPLEMENTED,
                "app-origin-upgrade",
                "App origins forward no protocol upgrade but WebSocket",
            )
            .into_response();
        }
        let value = cookie(request.headers(), SESSION_COOKIE);
        if value.is_none() && carries_bearer(request.headers()) {
            return self.as_bearer(&catalog, &server, request).await;
        }
        let session = match value {
            Some(value) => {
                let digest = digest(&value);
                match self
                    .hub
                    .app_origin_browser_session(&catalog, &config, &digest, &server)
                    .await
                {
                    Ok(session) => session.map(|session| (session, digest)),
                    Err(error) => return unavailable(&error),
                }
            }
            None => None,
        };
        let Some((session, digest)) = session else {
            return self.sign_in(&server, &request);
        };
        // Every app origin is same-site with every other, so the session's cookie alone
        // would let another server's page open a WebSocket as the person.
        if websocket(request.headers()) && !self.sent_from_origin(&server, request.headers()) {
            return private(
                Problem::new(
                    StatusCode::FORBIDDEN,
                    "app-origin-websocket-origin",
                    "WebSocket origin refused",
                )
                .detail(
                    "A WebSocket opened with the app's session comes from the app's own origin.",
                )
                .into_response(),
            );
        }
        self.as_person(
            &catalog,
            &config,
            &session,
            &server,
            request,
            Admission::Forward,
            Some(digest),
        )
        .await
    }

    /// No admitted session: a page load goes to the issuer to sign in, holding new state;
    /// anything else is refused.
    fn sign_in(&self, server: &ServerSlug, request: &Request) -> Response {
        if request.method() != Method::GET || !bridge::document_navigation(request.headers()) {
            return private(
                Problem::new(
                    StatusCode::UNAUTHORIZED,
                    "app-origin-sign-in-required",
                    "Sign-in required",
                )
                .detail("Open the app's page to sign in.")
                .into_response(),
            );
        }
        let return_to = request
            .uri()
            .path_and_query()
            .map(|path| path.as_str())
            .filter(|path| return_path(path))
            .unwrap_or("/");
        let state = match opaque() {
            Ok(state) => state,
            Err(error) => return unavailable(&error),
        };
        let mut response = see_other(&entry_url(&self.host, server, return_to, &digest(&state)));
        response.headers_mut().append(
            header::SET_COOKIE,
            set_cookie(STATE_COOKIE, &state, STATE_SECONDS),
        );
        response
    }

    /// `GET /_veoveo/session?code=…`: the browser that holds the code's state redeems it
    /// once for a session of the person on this app origin.
    async fn redeem(
        &self,
        server: &ServerSlug,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Response {
        let expired = || {
            refused(
                StatusCode::BAD_REQUEST,
                "Sign-in expired",
                "This sign-in did not complete in this browser in time. Open the app again.",
            )
        };
        if method != Method::GET {
            return expired();
        }
        let code = uri.query().and_then(|query| {
            let mut pairs = url::form_urlencoded::parse(query.as_bytes());
            match (pairs.next(), pairs.next()) {
                (Some((key, value)), None) if key == "code" && opaque_value(&value) => {
                    Some(value.into_owned())
                }
                _ => None,
            }
        });
        let (Some(code), Some(state)) = (code, cookie(headers, STATE_COOKIE)) else {
            return expired();
        };
        let store = self.hub.hub_store();
        let redeemed = match store
            .consume_app_origin_code(&digest(&code), &digest(&state), server)
            .await
        {
            Ok(Some(redeemed)) => redeemed,
            Ok(None) => return expired(),
            Err(error) => return unavailable(&error),
        };
        let family = match store.refresh_family(&redeemed.family).await {
            Ok(Some(family)) if family.revoked_at.is_none() && family.expires_at > Utc::now() => {
                family
            }
            Ok(_) => return expired(),
            Err(error) => return unavailable(&error),
        };
        let session = match opaque() {
            Ok(session) => session,
            Err(error) => return unavailable(&error),
        };
        if let Err(error) = store
            .insert_app_origin_session(&digest(&session), server, &redeemed.computer, &family.id)
            .await
        {
            return unavailable(&error);
        }
        let mut response = see_other(&redeemed.return_path);
        let headers = response.headers_mut();
        headers.append(
            header::SET_COOKIE,
            set_cookie(
                SESSION_COOKIE,
                &session,
                (family.expires_at - Utc::now()).num_seconds().max(0),
            ),
        );
        headers.append(header::SET_COOKIE, set_cookie(STATE_COOKIE, "", 0));
        response
    }
}

/// What an authenticated request on an app origin does once the person is admitted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Admission {
    /// Answer 204: the entry only decides.
    Decide,
    /// Forward the request to the instance the person selected.
    Forward,
    /// Forward the request to the content route of the instance the person selected, which
    /// decides each read itself.
    Content,
}

#[derive(Clone)]
struct Forward {
    origins: ServerOrigins,
    server: ServerSlug,
    profile: HubProfileId,
    admission: Admission,
    /// What admits the person again while the answer stays open; none for the entry's
    /// decision and the content domain's reads.
    credential: Option<Credential>,
}

/// What admitted a request on an app origin, which admits it again while it stays open.
#[derive(Clone)]
enum Credential {
    /// The app origin's session, by its cookie's digest, with the family it belongs to.
    Session {
        digest: Sha256Digest,
        family: HubRefreshFamilyId,
        expires_at: DateTime<Utc>,
    },
    /// A profile's bearer, which that profile's authentication admitted. One issued in a
    /// refresh family lasts as long as that family; any other, as long as itself.
    Bearer,
}

/// The person of an open WebSocket or of an answer still streaming, admitted again as at
/// its opening: by reads alone, so the checks write no audit record.
#[derive(Clone)]
struct Readmission {
    origins: ServerOrigins,
    server: ServerSlug,
    profile: HubProfileId,
    subject: AuthenticatedSubject,
    /// The instance the connection reached.
    deployment: DeploymentId,
    credential: Credential,
}

impl Readmission {
    /// When the credential itself ends, unless re-admission reads its end: a session at
    /// its own expiry, and a bearer outside any refresh family at the token's. A bearer
    /// issued in a family lasts as long as the family, which every re-admission reads,
    /// so a program that renews its token in that family keeps its connection: a
    /// connection cannot take a new token, as the Hub reads nothing in it.
    fn expires_at(&self) -> Option<DateTime<Utc>> {
        match &self.credential {
            Credential::Session { expires_at, .. } => Some(*expires_at),
            Credential::Bearer if self.subject.access_token.session_family.is_some() => None,
            Credential::Bearer => Some(self.subject.access_token.expires_at),
        }
    }

    /// Whether the person is still admitted, read under its own bound.
    async fn admitted(&self) -> bool {
        match tokio::time::timeout(crate::computers::ADMISSION_READ_TIMEOUT, self.readmit()).await {
            Ok(Ok(admitted)) => admitted,
            Ok(Err(error)) => {
                tracing::warn!(server = %self.server, %error, "an app origin's re-admission failed");
                false
            }
            Err(_) => {
                tracing::warn!(server = %self.server, "an app origin's re-admission timed out");
                false
            }
        }
    }

    /// The credential is still live, the person's selection still reaches the instance the
    /// connection reached, and the server's `app_origin` requirement still allows them.
    async fn readmit(&self) -> anyhow::Result<bool> {
        let hub = &self.origins.hub;
        let current = self.origins.catalog.current();
        let live = match &self.credential {
            Credential::Session { digest, family, .. } => {
                let Some(config) = current
                    .runtime
                    .as_ref()
                    .and_then(|runtime| runtime.computers.as_ref())
                    .map(|computers| computers.config().clone())
                else {
                    return Ok(false);
                };
                hub.app_origin_browser_session(&current, &config, digest, &self.server)
                    .await?
                    .is_some_and(|session| session.family() == family)
            }
            Credential::Bearer => {
                let token = &self.subject.access_token;
                let revoked = match &token.jwt_id {
                    Some(jwt_id) => hub
                        .jwt_revocation(&self.profile, &token.issuer, jwt_id, Utc::now())
                        .await?
                        .is_some(),
                    None => false,
                };
                let family = match &token.session_family {
                    Some(family) => {
                        hub.hub_store()
                            .refresh_family(family)
                            .await?
                            .is_some_and(|family| {
                                family.revoked_at.is_none() && family.expires_at > Utc::now()
                            })
                    }
                    None => true,
                };
                !revoked && family
            }
        };
        if !live {
            return Ok(false);
        }
        let snapshot = self.origins.catalog.snapshot();
        let composition = crate::execution::routed_composition(
            hub,
            snapshot.catalog(),
            Some(&self.subject.principal.id),
        )
        .await?;
        let selected = snapshot.selected(&composition);
        let Some(registered) = reached(
            &selected.current(),
            &self.subject,
            &self.server,
            Admission::Forward,
        ) else {
            return Ok(false);
        };
        if registered.deployment != self.deployment {
            return Ok(false);
        }
        let catalog = reached_catalog(&selected, &registered);
        allows(hub, &catalog, &self.subject, &self.profile, &self.server).await
    }

    /// Admit the person again every `recheck` until a refusal or the credential's end, then
    /// cancel `ended`; return at once when `ended` is cancelled first.
    async fn watch(self, recheck: Duration, ended: CancellationToken) {
        let lifetime = self
            .expires_at()
            .map(|expires_at| (expires_at - Utc::now()).to_std().unwrap_or_default());
        let expiry = async {
            match lifetime {
                Some(lifetime) => tokio::time::sleep(lifetime).await,
                None => std::future::pending().await,
            }
        };
        let checks = async {
            loop {
                tokio::time::sleep(recheck).await;
                if !self.admitted().await {
                    break;
                }
            }
        };
        tokio::select! {
            () = checks => {
                tracing::info!(server = %self.server, "an app origin's person is no longer admitted");
            }
            () = expiry => {
                tracing::info!(server = %self.server, "an app origin's credential expired");
            }
            () = ended.cancelled() => return,
        }
        ended.cancel();
    }
}

/// Whether a request opens a WebSocket.
fn websocket(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("websocket"))
}

/// Whether a request asks to upgrade to anything but a WebSocket.
fn upgrade_beyond_websocket(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .is_some_and(|value| !value.is_empty())
        && !websocket(headers)
}

/// Whether a request carries `Authorization: Bearer`.
fn carries_bearer(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
}

/// The profile whose protected resource a bearer's audience names, exactly one. The
/// audience is read before the token is verified only to choose the profile whose own
/// authentication then verifies all of it.
fn bearer_profile(catalog: &crate::HubCatalog, headers: &HeaderMap) -> Option<HubProfileId> {
    let (scheme, token) = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let payload = token.trim().split('.').nth(1)?;
    let claims: serde_json::Value = serde_json::from_slice(
        &base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload).ok()?,
    )
    .ok()?;
    let audiences: Vec<&str> = match &claims["aud"] {
        serde_json::Value::String(audience) => vec![audience.as_str()],
        serde_json::Value::Array(audiences) => audiences
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect(),
        _ => return None,
    };
    let mut profiles = catalog
        .profiles()
        .filter(|profile| audiences.contains(&profile.protected_resource.as_str()));
    match (profiles.next(), profiles.next()) {
        (Some(profile), None) => Some(profile.id.clone()),
        _ => None,
    }
}

/// The registration `subject` reaches for `server` in `selected`: a linked server's app
/// origin is the one of the runner they reach first. None when it serves no surface
/// `admission` needs.
fn reached(
    selected: &crate::HubCatalog,
    subject: &AuthenticatedSubject,
    server: &ServerSlug,
    admission: Admission,
) -> Option<crate::registration::RegisteredServer> {
    selected
        .server(server)
        .filter(|registered| registered.runner.is_none())
        .or_else(|| selected.shared_runner(&subject.principal, server))
        .cloned()
        .filter(|registered| {
            registered
                .surfaces
                .as_ref()
                .is_some_and(|surfaces| match admission {
                    Admission::Content => surfaces.content.is_some(),
                    Admission::Decide | Admission::Forward => surfaces.app_origin,
                })
        })
}

/// Whether `server`'s `app_origin` requirement, in `catalog`, allows `subject`.
async fn allows(
    hub: &HubState,
    catalog: &crate::HubCatalog,
    subject: &AuthenticatedSubject,
    profile: &HubProfileId,
    server: &ServerSlug,
) -> anyhow::Result<bool> {
    let target = PolicyTarget::AppOrigin {
        server: server.clone(),
    };
    let managed = hub
        .oauth_action_admitted(catalog, subject, HubAction::AppOrigin, &target)
        .await?;
    let decision = catalog.decide(crate::PolicyRequest {
        principal: &subject.principal,
        profile,
        action: HubAction::AppOrigin.into(),
        target: &target,
        trace_id: &trace_id(),
    });
    if !managed || decision.effect != PolicyEffect::Allow {
        tracing::info!(%server, reason = ?decision.reason, managed, "app origin request refused");
        return Ok(false);
    }
    Ok(true)
}

/// Join the person's upgraded connection to the server's, byte for byte, until either
/// ends or the person is no longer admitted.
async fn relay(
    answer: reqwest::Response,
    incoming: hyper::upgrade::OnUpgrade,
    readmission: Readmission,
    recheck: Duration,
    permit: OwnedSemaphorePermit,
) {
    let _permit = permit;
    let server = readmission.server.clone();
    let ended = CancellationToken::new();
    let watch = tokio::spawn(readmission.watch(recheck, ended.clone()));
    let transfer = async {
        let (caller, mut backend) = tokio::try_join!(
            async { incoming.await.map_err(anyhow::Error::from) },
            async { answer.upgrade().await.map_err(anyhow::Error::from) },
        )?;
        tokio::io::copy_bidirectional(&mut hyper_util::rt::TokioIo::new(caller), &mut backend)
            .await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        result = transfer => {
            if let Err(error) = result {
                tracing::debug!(%server, %error, "an app origin's WebSocket ended");
            }
        }
        () = ended.cancelled() => {
            tracing::info!(%server, "an app origin's WebSocket closed: its person is no longer admitted");
        }
    }
    ended.cancel();
    watch.abort();
}

/// An answer's stream that ends with an error once its person is no longer admitted.
fn admitted_stream(
    stream: impl Stream<Item = reqwest::Result<Bytes>> + Send + 'static,
    readmission: Readmission,
    recheck: Duration,
) -> impl Stream<Item = std::io::Result<Bytes>> + Send + 'static {
    async_stream::stream! {
        let ended = CancellationToken::new();
        // Dropping the stream, when the answer ends or its reader goes, ends the watch.
        let _stop = ended.clone().drop_guard();
        tokio::spawn(readmission.watch(recheck, ended.clone()));
        futures::pin_mut!(stream);
        loop {
            tokio::select! {
                item = stream.next() => match item {
                    Some(Ok(bytes)) => yield Ok(bytes),
                    Some(Err(error)) => {
                        yield Err(std::io::Error::other(error));
                        break;
                    }
                    None => break,
                },
                () = ended.cancelled() => {
                    yield Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "the app origin's person is no longer admitted",
                    ));
                    break;
                }
            }
        }
    }
}

/// The same selected request generation, restricted to the registration actually
/// reached. A runner's own declaration is authority, as on its MCP route.
fn reached_catalog(
    selected: &HubCatalogHandle,
    registered: &crate::registration::RegisteredServer,
) -> Arc<crate::HubCatalog> {
    selected
        .narrowed(&registered.slug, registered.deployment)
        .current()
}

/// The authenticated request on the app origin: admitted to the person's execution, it
/// reaches the server's authenticated routes on the instance they selected, when the
/// server's `app_origin` requirement allows them.
async fn forwarded(State(forward): State<Forward>, mut request: Request) -> Response {
    let Forward {
        origins,
        server,
        profile,
        admission,
        credential,
    } = forward;
    let Some(mut subject) = request.extensions().get::<AuthenticatedSubject>().cloned() else {
        return Problem::internal().into_response();
    };
    let snapshot = origins.catalog.snapshot();
    let admitted =
        match crate::execution::admit_execution(&origins.hub, snapshot.catalog(), &mut subject)
            .await
        {
            Ok(admitted) => admitted,
            Err(error) => return unavailable(&error),
        };
    let selected_catalog = snapshot.selected(&admitted.composition);
    let Some(registered) = reached(&selected_catalog.current(), &subject, &server, admission)
    else {
        return refused(
            StatusCode::NOT_FOUND,
            "No app here",
            "The instance you selected for this server serves no app origin.",
        );
    };
    let catalog = reached_catalog(&selected_catalog, &registered);
    if admission != Admission::Content {
        match allows(&origins.hub, &catalog, &subject, &profile, &server).await {
            Ok(true) => {}
            Ok(false) => {
                return refused(
                    StatusCode::FORBIDDEN,
                    "Not allowed",
                    &format!("You may not open {server}'s app."),
                );
            }
            Err(error) => return unavailable(&error),
        }
    }
    if admission == Admission::Decide {
        return StatusCode::NO_CONTENT.into_response();
    }
    let permissions = crate::policy::granted_permissions(
        &catalog.control_plane().authorization,
        &registered.authorization,
        &subject.principal,
    );
    // A runner's app origin reads the caller's grant on its linked repository, as its MCP
    // endpoint does.
    let repository = registered
        .runner
        .as_ref()
        .and_then(|runner| catalog.repository_grant(&subject.principal, &runner.repository));
    let bearer = match crate::mcp::forwarded_bearer(
        &origins.issuer,
        profile.clone(),
        &registered,
        &subject,
        permissions,
        repository,
        i64::from(BEARER_SECONDS),
    ) {
        Ok(bearer) => bearer,
        Err(error) => return unavailable(&error),
    };
    // The catalog's pool carries the native transport to factory sandboxes, as MCP's does.
    let pool = catalog.upstream_http().unwrap_or(&origins.upstream);
    let client = match pool.http_client(
        registered.deployment,
        &registered.endpoint,
        registered.branch.is_some(),
    ) {
        Ok(client) => client,
        Err(error) => return unavailable(&error),
    };
    // A WebSocket opens on the app origin alone, holding one of the server's places.
    let upgrade = admission == Admission::Forward && websocket(request.headers());
    let readmission = credential.map(|credential| Readmission {
        origins: origins.clone(),
        server: server.clone(),
        profile: profile.clone(),
        subject: subject.clone(),
        deployment: registered.deployment,
        credential,
    });
    let opening = match (upgrade, readmission.clone()) {
        (false, _) => None,
        (true, Some(readmission)) => {
            let Some(permit) = origins.websocket_permit(&server) else {
                tracing::warn!(%server, "an app origin holds its most WebSockets");
                return refused(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "App busy",
                    "This app has as many connections open as it may. Try again in a moment.",
                );
            };
            Some((hyper::upgrade::on(&mut request), readmission, permit))
        }
        (true, None) => return Problem::internal().into_response(),
    };
    let (parts, body) = request.into_parts();
    let mut url = registered.endpoint.url().clone();
    url.set_path(parts.uri.path());
    url.set_query(parts.uri.query());
    let mut headers = parts.headers;
    super::super::surfaces::strip_hop(&mut headers);
    strip_hub_cookies(&mut headers);
    let Ok(bearer) = HeaderValue::from_str(&format!("Bearer {bearer}")) else {
        return Problem::internal().into_response();
    };
    headers.insert(header::AUTHORIZATION, bearer);
    // A content route is the server's own, reached under its own name.
    if admission != Admission::Content {
        let host = origins.origins.app_origin(&server);
        let host = host
            .split_once("://")
            .map_or(host.as_str(), |(_, host)| host);
        let Ok(host) = HeaderValue::from_str(host) else {
            return Problem::internal().into_response();
        };
        headers.insert(header::HOST, host);
    }
    if opening.is_some() {
        upgrade_headers(&mut headers);
    }
    let body = if opening.is_some() {
        reqwest::Body::from(Bytes::new())
    } else {
        reqwest::Body::wrap_stream(body.into_data_stream())
    };
    let answer = match client
        .request(parts.method, url)
        .headers(headers)
        .body(body)
        .send()
        .await
    {
        Ok(answer) => answer,
        Err(error) => {
            tracing::warn!(%server, error = %error, "an app origin's server did not answer");
            return refused(
                StatusCode::BAD_GATEWAY,
                "App unavailable",
                "The app's server did not answer.",
            );
        }
    };
    let status = answer.status();
    let mut headers = answer.headers().clone();
    super::super::surfaces::strip_hop(&mut headers);
    strip_hub_set_cookies(&mut headers);
    if let Some((incoming, readmission, permit)) = opening
        && status == StatusCode::SWITCHING_PROTOCOLS
    {
        upgrade_headers(&mut headers);
        tokio::spawn(relay(
            answer,
            incoming,
            readmission,
            origins.limits.recheck,
            permit,
        ));
        let mut response = Response::new(Body::empty());
        *response.status_mut() = status;
        *response.headers_mut() = headers;
        return response;
    }
    let stream = answer.bytes_stream();
    let body = match readmission {
        Some(readmission) => {
            Body::from_stream(admitted_stream(stream, readmission, origins.limits.recheck))
        }
        None => Body::from_stream(stream),
    };
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

/// The fields that make a request or an answer a WebSocket's upgrade, which hop-by-hop
/// stripping removes.
fn upgrade_headers(headers: &mut HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

/// Whether a cookie name is one of the Hub's on an app origin.
fn hub_cookie(name: &str) -> bool {
    name == SESSION_COOKIE || name == STATE_COOKIE
}

/// Remove the Hub's cookies from a request, keeping the application's own.
fn strip_hub_cookies(headers: &mut HeaderMap) {
    let kept: Vec<String> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .filter(|item| {
            !item.is_empty() && !hub_cookie(item.split_once('=').map_or(*item, |(name, _)| name))
        })
        .map(str::to_owned)
        .collect();
    headers.remove(header::COOKIE);
    if !kept.is_empty()
        && let Ok(value) = HeaderValue::from_str(&kept.join("; "))
    {
        headers.insert(header::COOKIE, value);
    }
}

/// Remove an application's attempts to set the Hub's cookies, keeping its own.
fn strip_hub_set_cookies(headers: &mut HeaderMap) {
    let kept: Vec<HeaderValue> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter(|value| {
            value.to_str().ok().is_some_and(|value| {
                let name = value.split_once('=').map_or(value, |(name, _)| name).trim();
                !hub_cookie(name)
            })
        })
        .cloned()
        .collect();
    headers.remove(header::SET_COOKIE);
    for value in kept {
        headers.append(header::SET_COOKIE, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_authority_is_the_reached_registration_even_with_mixed_runner_declarations() {
        use crate::policy::PolicyCatalogView as _;
        use crate::registration::{RegistrationSnapshot, RunnerOf};
        use std::collections::BTreeMap;
        use veoveo_hub_sdk::registration::{AuthorizationDeclaration, Requirements, RouteAccess};
        use veoveo_hub_sdk::{ResolvedComponent, ResolvedComposition};
        let mut allowed =
            crate::test_catalog::registered_server("app-fixture", "https://allowed.example/mcp");
        allowed.branch = Some(crate::execution::BranchName::parse("main").unwrap());
        allowed.authorization = Arc::new(AuthorizationDeclaration {
            permissions: Vec::new(),
            requirements: Requirements {
                app_origin: Some(RouteAccess::Authenticated),
                ..Default::default()
            },
            uses: Vec::new(),
            calls_hub: false,
        });
        let mut denied = allowed.clone();
        denied.deployment = veoveo_types::DeploymentId::new();
        denied.branch = Some(crate::execution::BranchName::parse("dev").unwrap());
        denied.authorization = Arc::new(AuthorizationDeclaration {
            permissions: Vec::new(),
            requirements: Requirements {
                app_origin: Some(RouteAccess::Permission(
                    veoveo_types::PermissionName::parse("app-fixture.editor.use").unwrap(),
                )),
                ..Default::default()
            },
            uses: Vec::new(),
            calls_hub: false,
        });
        let neighbor = crate::test_catalog::registered_server(
            "neighbor-fixture",
            "https://neighbor.example/mcp",
        );
        let handles = |left: &crate::registration::RegisteredServer,
                       right: &crate::registration::RegisteredServer,
                       component| {
            let global =
                HubCatalogHandle::new(Arc::new(super::super::tests::catalog().with_registrations(
                    RegistrationSnapshot::new([left.clone(), right.clone(), neighbor.clone()]),
                )));
            assert!(
                global.current().server_authorization(&left.slug).is_none(),
                "unscoped ordinary or mixed-runner declarations remain ambiguous"
            );
            let composition = ResolvedComposition::new(BTreeMap::from([
                (left.slug.clone(), component),
                (
                    neighbor.slug.clone(),
                    ResolvedComponent::Deployment {
                        deployment: neighbor.deployment,
                    },
                ),
            ]));
            let selected = global.snapshot().selected(&composition);
            for registered in [left, right] {
                if selected
                    .current()
                    .registrations()
                    .deployment(&registered.deployment)
                    .is_none()
                {
                    continue;
                }
                let scoped = reached_catalog(&selected, registered);
                assert_eq!(
                    scoped.server_authorization(&registered.slug),
                    Some(registered.authorization.as_ref())
                );
                assert_eq!(
                    scoped.server(&registered.slug).unwrap().deployment,
                    registered.deployment
                );
                assert_eq!(
                    scoped.server(&neighbor.slug),
                    Some(&neighbor),
                    "unrelated selected namespaces remain available to their own checks"
                );
            }
            global
        };
        handles(
            &allowed,
            &denied,
            ResolvedComponent::Deployment {
                deployment: allowed.deployment,
            },
        );
        handles(
            &allowed,
            &denied,
            ResolvedComponent::Deployment {
                deployment: denied.deployment,
            },
        );
        allowed.branch = Some(crate::execution::BranchName::parse("linked").unwrap());
        denied.branch = allowed.branch.clone();
        allowed.runner = Some(RunnerOf {
            link: veoveo_hub_sdk::hub::LinkName::parse("team-a").unwrap(),
            repository: veoveo_hub_sdk::registration::RepositoryId::parse("ab".repeat(16)).unwrap(),
        });
        denied.runner = Some(RunnerOf {
            link: veoveo_hub_sdk::hub::LinkName::parse("team-b").unwrap(),
            repository: veoveo_hub_sdk::registration::RepositoryId::parse("cd".repeat(16)).unwrap(),
        });
        handles(
            &allowed,
            &denied,
            ResolvedComponent::Runners {
                runners: BTreeMap::from([
                    (
                        allowed.runner.as_ref().unwrap().link.clone(),
                        allowed.deployment,
                    ),
                    (
                        denied.runner.as_ref().unwrap().link.clone(),
                        denied.deployment,
                    ),
                ]),
            },
        );
    }

    #[test]
    fn a_return_path_stays_on_the_app_origin() {
        for path in ["/", "/workflows?id=1", "/a/b#c"] {
            assert!(return_path(path), "{path}");
        }
        for path in ["", "workflows", "//evil.example/", "/\\evil", "/a\r\nb"] {
            assert!(!return_path(path), "{path}");
        }
    }

    #[test]
    fn an_entry_respells_canonically_and_refuses_anything_else() {
        let state = digest("state");
        let entry = entry_url(
            "",
            &ServerSlug::parse("ledger").unwrap(),
            "/home?x=1",
            &state,
        );
        assert_eq!(entry_from_path(&entry).as_deref(), Some(entry.as_str()));
        assert!(entry.starts_with("/app-origins/ledger?path=%2Fhome%3Fx%3D1&state=sha256%3A"));
        for path in [
            "/app-origins/ledger?path=%2F".to_owned(),
            format!(
                "/app-origins/ledger?path=%2F%2Fevil&state={}",
                state.as_str()
            ),
            format!(
                "/app-origins/ledger?path=%2F&state={}&state={}",
                state.as_str(),
                state.as_str()
            ),
            format!(
                "/app-origins/ledger?path=%2F&state={}&other=1",
                state.as_str()
            ),
            format!("/app-origins/LEDGER!?path=%2F&state={}", state.as_str()),
            "/apps/time/now".to_owned(),
        ] {
            assert_eq!(entry_from_path(&path), None, "{path}");
        }
    }

    #[test]
    fn the_hubs_cookies_never_cross_to_or_from_the_application() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("ledger-auth=a; __Host-veoveo-app=b; theme=dark"),
        );
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("__Host-veoveo-app-state=c"),
        );
        strip_hub_cookies(&mut headers);
        assert_eq!(headers[header::COOKIE], "ledger-auth=a; theme=dark");
        let mut headers = HeaderMap::new();
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("ledger-auth=x; Path=/"),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("__Host-veoveo-app=y; Path=/"),
        );
        strip_hub_set_cookies(&mut headers);
        let set: Vec<_> = headers.get_all(header::SET_COOKIE).iter().collect();
        assert_eq!(set, ["ledger-auth=x; Path=/"]);
    }
}
