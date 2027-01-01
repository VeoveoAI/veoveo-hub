//! The Apps host end to end, in process: a real browser session of a ready Computer,
//! the host page, the bridge and its live-resource listens behind the Hub's request
//! observation, against a fake MCP endpoint of the Computers' profile behind the Hub's
//! own profile authentication. The endpoint serves a catalog of its own: the App,
//! another App of its server, another server's App and an App whose declared policy the
//! Hub refuses, with linked and unlinked tools; and it answers a listen with an event
//! stream of its own messages. Every credential and value is synthetic fixture data.
use std::sync::{
    Arc, Mutex, Once,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Json, Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use rmcp::model::{JsonObject, Resource, Tool};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;
use veoveo_hub_sdk::apps::{
    APP_ENTRY_META_KEY, ResourceUiMeta, UiCsp, UiVisibility, app_origin_entry, app_resource,
    app_resource_with_meta, link_tool_to_app,
};

use super::{AppOrigins, AppsService};
use crate::{HubCatalog, HubCatalogHandle, HubState};

/// A synthetic ML-DSA-87 PKCS#8 key, in seed form with the seed 1..=32, that the test
/// catalog's authorization server signs with.
pub(crate) const SIGNING_KEY: &str =
    "MDQCAQAwCwYJYIZIAWUDBAMTBCKAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";
const SIGNING_KEY_ENV: &str = "VEOVEO_APPS_TEST_SIGNING_KEY_B64";
const HOST: &str = "https://veoveo.example";
const SANDBOX: &str = "https://sandbox.apps.veoveo.example";
const BOARD: &str = "/apps/fixture/board.html";
/// The largest integer Time reports, which the bridge answers exactly.
const LARGEST: u64 = u64::MAX;

/// The test catalog with an authorization server that signs with [`SIGNING_KEY`].
pub(crate) fn catalog() -> HubCatalog {
    static KEY: Once = Once::new();
    // SAFETY: nextest runs each test in its own process, and this sets one variable
    // once, to one value, before any thread of the test reads it.
    KEY.call_once(|| unsafe { std::env::set_var(SIGNING_KEY_ENV, SIGNING_KEY) });
    let key = crate::http::auth_support::AccessTokenSigningKey::from_base64(SIGNING_KEY).unwrap();
    let mut plane: Value = serde_json::from_str(include_str!("../../testdata/hub.json")).unwrap();
    plane["authorizationServers"][0]["accessTokenKeyId"] = json!(key.key_id());
    for secret in plane["secrets"].as_array_mut().unwrap() {
        if secret["id"] == "veoveo_access_token_private_key" {
            secret["locator"] = json!(SIGNING_KEY_ENV);
        }
    }
    HubCatalog::from_control_plane(
        serde_json::from_value(plane).unwrap(),
        crate::catalog_fixture::binding(),
    )
    .unwrap()
}

/// The catalog the fake endpoint serves, in two resource pages.
fn resources() -> (Vec<Resource>, Vec<Resource>) {
    let board = app_resource_with_meta(
        "ui://fixture/board.html",
        "board",
        ResourceUiMeta {
            csp: Some(UiCsp {
                connect_domains: vec!["https://api.example.net".into()],
                frame_domains: vec!["https://fixture.apps.veoveo.example".into()],
                ..UiCsp::default()
            }),
            prefers_border: None,
        },
    )
    .with_title("Board </script>");
    let framing = app_resource_with_meta(
        "ui://fixture/framing.html",
        "framing",
        ResourceUiMeta {
            csp: Some(UiCsp {
                frame_domains: vec!["https://neighbor.apps.veoveo.example".into()],
                ..UiCsp::default()
            }),
            prefers_border: None,
        },
    );
    let mut plain = Resource::new("ui://fixture/plain.html", "plain");
    plain.mime_type = Some("text/html".into());
    let mut malformed = app_origin_entry(app_resource("ui://neighbor/malformed", "malformed"));
    malformed.meta.as_mut().unwrap().insert(
        APP_ENTRY_META_KEY.to_owned(),
        json!({"target":"app-origin","url":"https://elsewhere.example/"}),
    );
    // The fixture server is a linked one: the person holds grants on the repositories of
    // its links `team-a` and `team-b`, and the Hub's catalog names each runner's fixed
    // resources under its link, as a neighbor's are under its own scheme.
    (
        vec![
            board,
            app_resource("ui://neighbor/board.html", "board"),
            Resource::new("fixture://team-a/status", "status"),
            Resource::new("neighbor://team-a/status", "status"),
        ],
        vec![
            app_resource("ui://fixture/other.html", "other"),
            framing,
            plain,
            app_origin_entry(app_resource("ui://neighbor/workspace", "workspace")),
            app_origin_entry(app_resource("ui://missing/workspace", "missing")),
            app_origin_entry(app_resource("ui://neighbor/repeated", "repeated")),
            app_origin_entry(app_resource("ui://neighbor/repeated", "duplicate")),
            malformed,
            Resource::new("fixture://team-b/status", "status"),
        ],
    )
}

fn tools() -> Vec<Tool> {
    let tool = |name: &str| {
        Tool::new(
            name.to_owned(),
            "fixture tool",
            serde_json::from_value::<JsonObject>(json!({"type": "object"})).unwrap(),
        )
    };
    let board = "ui://fixture/board.html";
    vec![
        link_tool_to_app(tool("fixture__move"), board, &[UiVisibility::App]),
        link_tool_to_app(tool("fixture__summarize"), board, &[UiVisibility::Model]),
        link_tool_to_app(tool("fixture__other"), "ui://fixture/other.html", &[]),
        tool("fixture__unlinked"),
        link_tool_to_app(tool("neighbor__play"), "ui://neighbor/board.html", &[]),
    ]
}

/// What the fake endpoint received, as it received it.
#[derive(Debug, Clone)]
struct Received {
    method: String,
    name: Option<String>,
    params: Value,
    /// The App the bridge named on the in-process request.
    caller: Option<String>,
}

#[derive(Default)]
struct HeldResponse {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[derive(Clone)]
struct Endpoint {
    hold: Arc<Mutex<Option<Arc<HeldResponse>>>>,
    received: Arc<Mutex<Vec<Received>>>,
    /// The JSON text of every listen message the endpoint sent.
    sent: Arc<Mutex<Vec<String>>>,
    /// How many of the listen streams it opened have closed.
    closes: Arc<AtomicUsize>,
    incomplete: Arc<std::sync::atomic::AtomicBool>,
}

/// The Hub's own profile authentication, which admits every request of `/mcp/{profile}`:
/// the bearer's signature, issuer, audience and scope, its invocation authority, its
/// session family's state and revocation, and its authentication record.
pub(crate) fn profile_authentication(
    hub: &HubState,
    catalog: &HubCatalogHandle,
) -> crate::http::ProfileAuthState {
    use base64::Engine as _;
    let issuer = veoveo_hub_sdk::TokenIssuer::parse(HOST).unwrap();
    let key = || {
        veoveo_hub_sdk::HubInternalSigningKey::new(
            base64::engine::general_purpose::STANDARD
                .decode(SIGNING_KEY)
                .unwrap(),
        )
        .unwrap()
    };
    let registrations = crate::registration::RegistrationService::new(
        hub.platform_store().clone(),
        catalog.clone(),
        crate::registration::RegistrationIdentity {
            issuer: issuer.clone(),
            signing_key: key(),
            verification_key: None,
        },
        crate::registration::ServerDatabase {
            url: veoveo_hub_sdk::registration::DatabaseUrl::new(
                url::Url::parse("postgres://127.0.0.1/unused").unwrap(),
            )
            .unwrap(),
        },
        std::time::Duration::from_secs(60),
        Some(AppOrigins::new(HOST, SANDBOX.parse().unwrap()).unwrap()),
    )
    .unwrap();
    let delegation = crate::delegation::DelegationService::new(
        registrations,
        catalog.clone(),
        hub.clone(),
        veoveo_hub_sdk::HubInternalTokenIssuer::new(issuer, key()).unwrap(),
    )
    .unwrap();
    crate::http::ProfileAuthState {
        catalog: catalog.clone(),
        hub_state: hub.clone(),
        deployment: veoveo_hub_sdk::PublicDeployment::new(HOST).unwrap(),
        auth_http: Arc::new(parking_lot::RwLock::new(reqwest::Client::new())),
        delegation,
    }
}

/// Counts the listen streams the endpoint opened that have closed since.
struct Closes(Arc<AtomicUsize>);

impl Drop for Closes {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// The endpoint's answer to a listen: its acknowledgement and one update, each naming
/// the listen, then nothing until the stream closes. A listen of `fixture://ending`
/// ends at once with the listen's final response instead. Every message it sends is
/// recorded as the JSON text it sent.
fn listen_stream(endpoint: &Endpoint, id: &Value, params: &Value) -> Response {
    let named = json!({"io.modelcontextprotocol/subscriptionId": id});
    let uris = params["notifications"]["resourceSubscriptions"].clone();
    let ending = uris == json!(["fixture://ending"]);
    let mut messages = vec![json!({
        "jsonrpc": "2.0",
        "method": "notifications/subscriptions/acknowledged",
        "params": {"_meta": named, "notifications": {"resourceSubscriptions": uris}}
    })];
    messages.push(if ending {
        json!({"jsonrpc": "2.0", "id": id, "result": {"_meta": named}})
    } else {
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/resources/updated",
            "params": {"_meta": named, "uri": uris[0]}
        })
    });
    let messages: Vec<String> = messages.iter().map(Value::to_string).collect();
    endpoint
        .sent
        .lock()
        .unwrap()
        .extend(messages.iter().cloned());
    let closes = Closes(endpoint.closes.clone());
    let body = async_stream::stream! {
        let _closes = closes;
        for message in messages {
            yield Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(format!("data: {message}\n\n")));
        }
        if !ending {
            std::future::pending::<()>().await;
        }
    };
    (
        [(header::CONTENT_TYPE, "text/event-stream")],
        Body::from_stream(body),
    )
        .into_response()
}

async fn mcp(State(endpoint): State<Endpoint>, request: Request) -> Response {
    let headers = request.headers().clone();
    // The Hub's MCP endpoint refuses a request without the browser request's correlation.
    assert!(
        request
            .extensions()
            .get::<crate::request_observation::RequestObservation>()
            .is_some(),
        "the in-process request carries the browser request's correlation"
    );
    // The Hub's profile authentication admitted the person's bearer of the session.
    let subject = request
        .extensions()
        .get::<crate::AuthenticatedSubject>()
        .cloned()
        .expect("the profile authentication admits the bearer");
    assert!(
        subject.access_token.session_family.is_some(),
        "the bearer names the session"
    );
    assert_eq!(
        subject.access_token.oauth_client_id.as_str(),
        "operator-local-public"
    );
    let caller = request
        .extensions()
        .get::<super::AppCaller>()
        .map(|caller| caller.uri().to_owned());
    let bytes = axum::body::to_bytes(request.into_body(), usize::MAX)
        .await
        .unwrap();
    let message: Value = serde_json::from_slice(&bytes).unwrap();
    let method = message["method"].as_str().unwrap().to_owned();
    let params = message["params"].clone();
    let lifetime = subject.access_token.expires_at - subject.access_token.issued_at;
    if method == "subscriptions/listen" {
        assert!(
            lifetime > chrono::TimeDelta::seconds(60) && lifetime <= chrono::TimeDelta::minutes(15),
            "a listen's bearer lives as long as a listen's forwarded token: {lifetime}"
        );
    } else {
        assert!(
            lifetime <= chrono::TimeDelta::seconds(60),
            "a request's bearer lives at most a minute"
        );
    }
    assert_eq!(headers["mcp-protocol-version"], "2026-07-28");
    assert_eq!(headers["mcp-method"], method.as_str());
    let meta = &params["_meta"];
    assert_eq!(
        meta["io.modelcontextprotocol/protocolVersion"],
        "2026-07-28"
    );
    assert_eq!(
        meta["io.modelcontextprotocol/clientInfo"]["name"],
        "veoveo-hub-apps"
    );
    let extensions = &meta["io.modelcontextprotocol/clientCapabilities"]["extensions"];
    assert!(
        extensions["io.modelcontextprotocol/ui"].is_object(),
        "Apps traffic declares the Apps extension"
    );
    assert!(
        extensions["io.modelcontextprotocol/tasks"].is_object(),
        "Apps traffic declares Tasks"
    );
    endpoint.received.lock().unwrap().push(Received {
        method: method.clone(),
        name: headers
            .get("mcp-name")
            .map(|value| value.to_str().unwrap().to_owned()),
        params: params.clone(),
        caller,
    });
    if method == "subscriptions/listen" {
        return listen_stream(&endpoint, &message["id"], &params);
    }
    if (method == "resources/list" && params["cursor"] == "second")
        || matches!(method.as_str(), "resources/read" | "tools/call")
    {
        let hold = endpoint.hold.lock().unwrap().take();
        if let Some(page) = hold {
            page.entered.notify_one();
            page.release.notified().await;
        }
    }
    let (first, second) = resources();
    let answer = match method.as_str() {
        "resources/list" if params.get("cursor").is_none() => {
            json!({"result": {"resources": first, "nextCursor": "second"}})
        }
        "resources/list"
            if endpoint
                .incomplete
                .load(std::sync::atomic::Ordering::Relaxed) =>
        {
            json!({
                "result": {"resources": second, "_meta": {"ai.veoveo/hub": {"discovery": {"failures": [
                    {"server":"fixture","surface":"resources","code":"discovery_pending"},
                    {"server":"elsewhere","surface":"resources","code":"upstream_unavailable"}
                ]}}}}
            })
        }
        "resources/list" => json!({"result": {"resources": second}}),
        "tools/list" => json!({"result": {"tools": tools()}}),
        "tools/call" => json!({"result": {
            "content": [{"type": "text", "text": "moved"}],
            "structuredContent": {"called": params["name"], "largest": LARGEST}
        }}),
        "resources/read" => json!({"result": {"contents": [{
            "uri": params["uri"], "mimeType": "text/html;profile=mcp-app", "text": "<!doctype html><p>board</p>"
        }]}}),
        "tasks/get" => {
            json!({"error": {"code": -32602, "message": "unknown Task", "data": {"taskId": params["taskId"]}}})
        }
        _ => json!({"error": {"code": -32601, "message": "unknown method"}}),
    };
    let mut answer = answer.as_object().unwrap().clone();
    answer.insert("jsonrpc".into(), json!("2.0"));
    answer.insert("id".into(), message["id"].clone());
    Json(Value::Object(answer)).into_response()
}

struct Fixture {
    hold: Arc<Mutex<Option<Arc<HeldResponse>>>>,
    router: Router,
    catalog: HubCatalogHandle,
    hub: HubState,
    cookie: String,
    received: Arc<Mutex<Vec<Received>>>,
    sent: Arc<Mutex<Vec<String>>>,
    closes: Arc<AtomicUsize>,
    incomplete: Arc<std::sync::atomic::AtomicBool>,
}

/// The listens one browser session may hold in these tests, and how soon an open listen
/// notices that its session ended.
const LIMITS: super::ListenLimits = super::ListenLimits {
    per_session: std::num::NonZeroUsize::new(2).unwrap(),
    recheck: std::time::Duration::from_millis(100),
};

impl Fixture {
    async fn start(
        db: &crate::test_store::TestDb,
    ) -> (Self, crate::computers::test_fixture::AppsOwner) {
        let owner = crate::computers::test_fixture::apps_owner(db, catalog()).await;
        let catalog = HubCatalogHandle::new(Arc::new(owner.catalog.clone()));
        let endpoint = Endpoint {
            hold: Arc::default(),
            received: Arc::default(),
            sent: Arc::default(),
            closes: Arc::default(),
            incomplete: Arc::default(),
        };
        // The fake endpoint stands where the Hub's MCP handler does, behind the Hub's own
        // profile authentication, as `/mcp/{profile}` is.
        let mcp = Router::new()
            .route("/mcp/{profile}", post(mcp))
            .with_state(endpoint.clone())
            .layer(axum::middleware::from_fn_with_state(
                profile_authentication(&owner.hub, &catalog),
                crate::http::authenticate_profile,
            ));
        let router = AppsService::new(
            catalog.clone(),
            owner.hub.clone(),
            AppOrigins::new(HOST, SANDBOX.parse().unwrap()).unwrap(),
            "veoveo.example",
            mcp,
            LIMITS,
        )
        .unwrap()
        .router()
        .layer(axum::middleware::from_fn(
            crate::request_observation::observe_request,
        ));
        (
            Self {
                hold: endpoint.hold,
                router,
                catalog,
                hub: owner.hub.clone(),
                cookie: owner.cookie.clone(),
                received: endpoint.received,
                sent: endpoint.sent,
                closes: endpoint.closes,
                incomplete: endpoint.incomplete,
            },
            owner,
        )
    }

    /// Open a listen of `uris` with the request `id`: its response, whose body is the
    /// listen's stream when it opened.
    async fn listen(&self, id: &str, notifications: Value) -> Response {
        let body = json!({
            "jsonrpc": "2.0", "id": id, "method": "subscriptions/listen",
            "params": {"notifications": notifications}
        });
        self.router
            .clone()
            .oneshot(self.bridge(Some(HOST), body.to_string()))
            .await
            .unwrap()
    }

    /// Wait until `count` of the endpoint's listen streams have closed.
    async fn closed(&self, count: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while self.closes.load(Ordering::SeqCst) < count {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{count} upstream listens closed"));
    }

    async fn send(&self, request: axum::http::Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, headers, body.to_vec())
    }

    fn open(&self, path: &str, signed_in: bool) -> axum::http::Request<Body> {
        let mut request = axum::http::Request::get(path)
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-dest", "document");
        if signed_in {
            request = request.header(header::COOKIE, format!("__Host-computer={}", self.cookie));
        }
        request.body(Body::empty()).unwrap()
    }

    fn bridge(&self, origin: Option<&str>, body: impl Into<Body>) -> axum::http::Request<Body> {
        let mut request = axum::http::Request::post(BOARD)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, format!("__Host-computer={}", self.cookie));
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        request.body(body.into()).unwrap()
    }

    /// One view request through the bridge; its status and JSON-RPC response text.
    async fn call(&self, method: &str, params: Value) -> (StatusCode, String) {
        let body = json!({"jsonrpc": "2.0", "id": "view-7", "method": method, "params": params});
        let (status, _, bytes) = self.send(self.bridge(Some(HOST), body.to_string())).await;
        (status, String::from_utf8(bytes).unwrap())
    }

    /// The methods the endpoint received since the last call, and clears them.
    fn received(&self) -> Vec<Received> {
        std::mem::take(&mut *self.received.lock().unwrap())
    }
}

fn response(text: &str) -> Value {
    let response: Value = serde_json::from_str(text).unwrap();
    assert_eq!(response["jsonrpc"], "2.0");
    assert_eq!(response["id"], "view-7", "the view's own id");
    response
}

#[tokio::test]
async fn the_host_opens_only_an_app_the_person_sees_and_signs_in_first() {
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        let db = crate::test_store::TestDb::new().await;
        let (fixture, _owner) = Fixture::start(&db).await;

        let (status, headers, body) = fixture.send(fixture.open(BOARD, true)).await;
        let page = String::from_utf8(body).unwrap();
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            "default-src 'none'; script-src 'self'; connect-src 'self'; \
             frame-src https://sandbox.apps.veoveo.example; img-src 'self' data:; base-uri 'none'; \
             form-action 'none'; frame-ancestors 'none'"
        );
        assert_eq!(
            headers[header::CACHE_CONTROL],
            "private, no-store, no-transform"
        );
        let data = page
            .split_once("<script type=\"application/json\" id=\"app\">")
            .and_then(|(_, rest)| rest.split_once("</script>"))
            .map(|(data, _)| data)
            .unwrap();
        let data: Value = serde_json::from_str(data).unwrap();
        assert_eq!(data["uri"], "ui://fixture/board.html");
        assert_eq!(data["title"], "Board </script>", "the title is data, never markup");
        assert_eq!(data["sandbox"], SANDBOX);
        let proxy = data["proxy"].as_str().unwrap().strip_prefix(SANDBOX).unwrap();
        let (digest, query) = proxy.strip_prefix("/?digest=").unwrap().split_once('&').unwrap();
        assert_eq!(query, "declared=1&connect=https%3A%2F%2Fapi.example.net&frame=https%3A%2F%2Ffixture.apps.veoveo.example");
        let sandbox = |host: &str, path: &str| {
            let origins = AppOrigins::new(host, SANDBOX.parse().unwrap()).unwrap();
            super::SandboxProxy::new(origins, None, None).router().oneshot(
                Request::get(path)
                    .header("x-forwarded-host", "sandbox.apps.veoveo.example")
                    .body(Body::empty()).unwrap()
            )
        };
        for _ in 0..2 {
            let response = sandbox(HOST, proxy).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let headers = response.headers();
            assert_eq!(headers[header::CACHE_CONTROL], "private, max-age=31536000, immutable, no-transform");
            assert!(!headers.contains_key(header::SET_COOKIE));
            let csp = headers[header::CONTENT_SECURITY_POLICY].clone();
            assert!(csp.to_str().unwrap().contains("connect-src https://api.example.net;"));
            let html = axum::body::to_bytes(response.into_body(), 65536).await.unwrap();
            let hash = Sha256::new().chain_update(&html).chain_update([0]).chain_update(csp).finalize();
            assert_eq!(digest, hex::encode(&hash[..16]));
        }
        for (issuer, path) in [
            (HOST, proxy.replace("api.example.net", "different.example.net")),
            (HOST, format!("{proxy}&digest={digest}")),
            ("https://other.example", proxy.to_owned()),
        ] {
            let response = sandbox(issuer, &path).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        let bare = sandbox(HOST, "/").await.unwrap();
        assert_eq!(bare.headers()[header::CACHE_CONTROL], "private, no-store, no-transform");
        assert_eq!(data["csp"]["connectDomains"], json!(["https://api.example.net"]));
        assert!(
            data.get("appOrigin").is_none(),
            "a server that declares no app origin is no target of ui/open-link"
        );
        assert_eq!(
            data["appPages"], "/apps/",
            "ui/open-link opens another App's page"
        );
        assert_eq!(
            data["viewPages"], "/view/",
            "the host admits a file's page beside the Computer's programs"
        );
        assert_eq!(
            data["computerApps"], "/computer/apps/",
            "ui/open-link opens the person's own Computer's programs on this origin"
        );
        assert!(page.contains("<title>Board &lt;/script&gt;</title>"));
        assert!(page.contains("href=\"/\" aria-label=\"Veoveo home\""));
        assert!(page.contains("<bdi class=\"account-name\">Owner</bdi>"));
        let script = page
            .split_once("<script src=\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(src, _)| src.to_owned())
            .unwrap();
        assert_eq!(fixture.received().len(), 2, "both resource pages were read");

        // Signed out, a page load signs in and comes back; anything else is refused.
        let (status, headers, _) = fixture.send(fixture.open(BOARD, false)).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(headers[header::LOCATION], "/computer");
        assert_eq!(
            headers[header::SET_COOKIE],
            "__Host-computer-return=/apps/fixture/board.html; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax"
        );
        let deep_link = "/apps/fixture/board.html?view=files&previewPath=room%2Fa%3Btest.usd";
        let (status, headers, _) = fixture.send(fixture.open(deep_link, false)).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(headers[header::LOCATION], "/computer");
        assert_eq!(
            headers[header::SET_COOKIE].to_str().unwrap(),
            format!("__Host-computer-return={deep_link}; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax"),
        );
        let fetch = axum::http::Request::get(BOARD).body(Body::empty()).unwrap();
        assert_eq!(fixture.send(fetch).await.0, StatusCode::UNAUTHORIZED);

        for (path, status) in [
            ("/apps/fixture/absent.html", StatusCode::NOT_FOUND),
            ("/apps/fixture/plain.html", StatusCode::NOT_FOUND),
            ("/apps/sandbox/board.html", StatusCode::NOT_FOUND),
            ("/apps/fixture/%62oard.html", StatusCode::NOT_FOUND),
            ("/apps/fixture/framing.html", StatusCode::BAD_GATEWAY),
        ] {
            let (got, _, body) = fixture.send(fixture.open(path, true)).await;
            assert_eq!(got, status, "{path}: {}", String::from_utf8_lossy(&body));
        }
        let (_, _, body) = fixture.send(fixture.open("/apps/fixture/framing.html", true)).await;
        assert!(String::from_utf8(body).unwrap().contains("an App frames only its own server&#39;s app origin"));

        // The page names its script by the script's digest, which any cache may keep.
        let digest = script
            .strip_prefix("/apps/host-")
            .and_then(|rest| rest.strip_suffix(".js"))
            .unwrap();
        let (status, headers, body) = fixture
            .send(axum::http::Request::get(&script).body(Body::empty()).unwrap())
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_TYPE], "text/javascript; charset=utf-8");
        assert_eq!(headers[header::CACHE_CONTROL], "public, max-age=31536000, immutable");
        let body = String::from_utf8(body).unwrap();
        assert!(body.contains("allow-scripts allow-same-origin"));
        // One read, independent of proxy readiness. Only the trusted
        // frame can release its answer to the sandbox.
        assert_eq!(body.matches("void load();").count(), 1);
        assert_eq!(body.matches(r#"bridge("resources/read", { uri: config.uri })"#).count(), 1);
        let read = body.find(r#"bridge("resources/read""#).unwrap();
        let wait = body.find("await ready;").unwrap();
        let delivery = body.find("ui/notifications/sandbox-resource-ready").unwrap();
        assert!(read < wait && wait < delivery);
        assert!(body[wait..delivery].contains("if (closed || signedOut) return;"));
        let sender = body.find("event.source !== frame.contentWindow || event.origin !== config.sandbox").unwrap();
        let ready = body.find(r#"message.method === "ui/notifications/sandbox-proxy-ready") proxyReady();"#).unwrap();
        assert!(sender < ready);
        assert!(body.contains("url.pathname.startsWith(config.computerApps)"));
        assert!(body.contains("url.pathname.startsWith(config.viewPages)"));
        assert!(body.contains("url.pathname.startsWith(config.appPages)"));
        assert!(body.contains("catalogRecordLocation(supplied, url, window.location.origin)"));
        assert!(body.contains(r#"url.pathname !== "/catalog""#));
        assert!(body.contains(r##"url.hash.startsWith("#record=")"##));
        assert!(body.contains("encodeURIComponent(record) !== encoded"));
        assert!(body.contains("target.href !== record"));
        assert!(body.contains("!appOrigin && !computer && !view && !app && !catalog"));
        assert!(body.contains("ui/notifications/tool-input"));
        assert!(body.contains("ai.veoveo/app-location"));
        assert!(body.contains(r#"new Set(["tools/call", "resources/list", "resources/read", ...taskMethods])"#));
        assert_eq!(digest, hex::encode(&Sha256::digest(body.as_bytes())[..16]));
        let stale = axum::http::Request::get("/apps/host.js").body(Body::empty()).unwrap();
        assert_eq!(fixture.send(stale).await.0, StatusCode::NOT_FOUND);
    })
    .await
    .expect("App host page deadline");
}

#[tokio::test]
async fn app_resources_reject_late_answers_only_for_the_person_who_switched() {
    tokio::time::timeout(std::time::Duration::from_secs(45), async {
        let db = crate::test_store::TestDb::new().await;
        let (fixture, _owner) = Fixture::start(&db).await;
        for (principal, changed) in [
            ("https://identity.example#alice", true),
            ("https://identity.example#other", false),
        ] {
            let bridge = |method: &str, params: Value| {
                fixture.bridge(
                    Some(HOST),
                    json!({
                        "jsonrpc": "2.0", "id": "view-7", "method": method, "params": params
                    })
                    .to_string(),
                )
            };
            let read = bridge("resources/read", json!({"uri": "ui://fixture/board.html"}));
            let call = bridge("tools/call", json!({"name":"move","arguments":{}}));
            for (request, field) in [
                (fixture.open("/", true), ""),
                (fixture.open(BOARD, true), ""),
                (bridge("resources/list", json!({})), "resources"),
                (read, "contents"),
                (call, "content"),
            ] {
                let page = Arc::new(HeldResponse::default());
                *fixture.hold.lock().unwrap() = Some(page.clone());
                let path = request.uri().path().to_owned();
                let method = request.method().clone();
                let signal = async {
                    page.entered.notified().await;
                    let _ = fixture
                        .hub
                        .selection_changes
                        .send(veoveo_types::PrincipalId::parse(principal).unwrap());
                    page.release.notify_one();
                };
                let ((status, headers, bytes), ()) = tokio::join!(fixture.send(request), signal);
                let body = String::from_utf8(bytes).unwrap();
                assert!(!headers.contains_key(header::LOCATION));
                match (method, path.as_str()) {
                    (axum::http::Method::GET, "/") => {
                        assert_eq!(status, StatusCode::OK);
                        assert_eq!(body.contains(BOARD), !changed);
                        assert_eq!(body.contains("data-partial"), changed);
                    }
                    (axum::http::Method::GET, BOARD) => {
                        assert_eq!(
                            status,
                            if changed {
                                StatusCode::SERVICE_UNAVAILABLE
                            } else {
                                StatusCode::OK
                            }
                        );
                        assert_eq!(body.contains("Try again"), changed);
                    }
                    (axum::http::Method::POST, BOARD) => {
                        assert_eq!(status, StatusCode::OK);
                        let answer = response(&body);
                        let discard = changed && field != "content";
                        assert_eq!(answer["error"].is_object(), discard, "{field}");
                        assert_eq!(answer["result"][field].is_array(), !discard, "{field}");
                        if discard {
                            assert!(!body.contains("<p>board</p>"));
                        }
                    }
                    _ => panic!("unexpected App fixture request"),
                }
            }
        }
    })
    .await
    .expect("delayed App page deadline");
}

#[tokio::test]
async fn the_home_page_links_the_apps_the_person_sees_and_signs_in_first() {
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        let db = crate::test_store::TestDb::new().await;
        let (fixture, _owner) = Fixture::start(&db).await;

        let (status, headers, body) = fixture.send(fixture.open("/", true)).await;
        let page = String::from_utf8(body).unwrap();
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page.contains("href=\"/apps/fixture/board.html\""), "{page}");
        assert!(
            page.contains("Board &lt;/script&gt;"),
            "a title is data, never markup: {page}"
        );
        assert!(
            !page.contains("/apps/fixture/plain.html"),
            "not an App: {page}"
        );
        assert!(page.contains("href=\"/computer\""), "{page}");
        assert!(page.contains("href=\"/catalog\""));
        assert!(page.contains("<bdi class=\"account-name\">Owner</bdi>"));
        assert!(page.contains(super::pages::home_script_path()));
        assert!(!page.contains("data-partial"));
        assert_eq!(
            headers[header::CACHE_CONTROL],
            "private, no-store, no-transform"
        );
        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; \
             form-action 'none'; frame-ancestors 'none'"
        );

        // A failure on the later page preserves healthy cards. It neither
        // authorizes the missing App nor exposes other providers to the frame.
        fixture.incomplete.store(true, std::sync::atomic::Ordering::Relaxed);
        let (status, _, body) = fixture.send(fixture.open("/", true)).await;
        assert_eq!(status, StatusCode::OK);
        let page = String::from_utf8(body).unwrap();
        assert!(page.contains(BOARD) && page.contains("data-partial"));
        assert!(!page.contains("elsewhere"));
        let missing = "/apps/fixture/unknown.html";
        let (status, headers, body) = fixture.send(fixture.open(missing, true)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(headers.get(header::LOCATION).is_none());
        assert!(String::from_utf8(body).unwrap().contains("Try again"));
        let (_, text) = fixture.call("resources/list", json!({})).await;
        assert_eq!(
            response(&text)["result"]["_meta"]["ai.veoveo/hub"]["discovery"]["failures"],
            json!([{"server":"fixture","surface":"resources","code":"discovery_pending"}])
        );
        fixture.incomplete.store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(fixture.send(fixture.open(missing, true)).await.0, StatusCode::NOT_FOUND);
        let (_, _, restored) = fixture.send(fixture.open("/", true)).await;
        assert!(!String::from_utf8(restored).unwrap().contains("data-partial"));

        // Signed out, a page load signs in and comes back; anything else is refused.
        let (status, headers, _) = fixture.send(fixture.open("/", false)).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(headers[header::LOCATION], "/computer");
        assert_eq!(
            headers[header::SET_COOKIE],
            "__Host-computer-return=/; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax"
        );
        let fetch = axum::http::Request::get("/").body(Body::empty()).unwrap();
        assert_eq!(fixture.send(fetch).await.0, StatusCode::UNAUTHORIZED);
    })
    .await
    .expect("the test finished in time");
}

#[tokio::test]
async fn signed_in_account_is_private_to_the_trusted_pages_of_its_caller() {
    use crate::{
        contract::PrincipalDisplayName,
        person::{Email, Person},
    };
    use veoveo_types::{PrincipalId, TenantId};

    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        let db = crate::test_store::TestDb::new().await;
        let (fixture, owner) = Fixture::start(&db).await;
        let store = fixture.hub.hub_store();
        for (tenant, principal, email) in [
            (
                "tenant-a",
                "https://identity.example#alice",
                "owner<&>@example.test",
            ),
            (
                "tenant-a",
                "https://identity.example#bob",
                "other@example.test",
            ),
            (
                "tenant-b",
                "https://identity.example#alice",
                "elsewhere@example.test",
            ),
        ] {
            store
                .record_person(
                    &Person {
                        tenant: TenantId::parse(tenant).unwrap(),
                        principal: PrincipalId::parse(principal).unwrap(),
                        name: PrincipalDisplayName::new("Same <name>").unwrap(),
                        email: Some(Email::parse(email).unwrap()),
                    },
                    chrono::Utc::now(),
                )
                .await
                .unwrap();
        }
        for path in ["/", BOARD] {
            let (status, headers, body) = fixture.send(fixture.open(path, true)).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                headers[header::CACHE_CONTROL],
                "private, no-store, no-transform"
            );
            assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
            let page = String::from_utf8(body).unwrap();
            assert!(page.contains("<bdi class=\"account-name\">Same &lt;name&gt;</bdi>"));
            assert!(
                page.contains("<bdi class=\"account-email\">owner&lt;&amp;&gt;@example.test</bdi>")
            );
            for private in [
                "https://identity.example#alice",
                "owner<&>@example.test",
                "other@example.test",
                "elsewhere@example.test",
            ] {
                assert!(!page.contains(private));
            }
            if path == BOARD {
                let (_, config) = page
                    .split_once("<script type=\"application/json\" id=\"app\">")
                    .unwrap();
                let (config, _) = config.split_once("</script>").unwrap();
                assert!(!config.contains("Same"));
                assert!(!config.contains("example.test"));
            }
        }
        let (status, view) = fixture
            .call("resources/read", json!({"uri":"ui://fixture/board.html"}))
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(view.contains("<p>board</p>"));
        assert!(!view.contains("example.test"));
        assert!(!view.contains("hub-account"));

        // The IdP may have no readable name. Its subject fallback is not a display name here.
        store
            .record_person(
                &Person {
                    tenant: TenantId::parse("tenant-a").unwrap(),
                    principal: PrincipalId::parse("https://identity.example#alice").unwrap(),
                    name: PrincipalDisplayName::new("alice").unwrap(),
                    email: None,
                },
                chrono::Utc::now(),
            )
            .await
            .unwrap();
        let (status, _, page) = fixture.send(fixture.open("/", true)).await;
        assert_eq!(status, StatusCode::OK);
        let page = String::from_utf8(page).unwrap();
        assert!(page.contains("<bdi class=\"account-name\">Owner</bdi>"));
        assert!(!page.contains(">alice</bdi>"));
        assert!(!page.contains("class=\"account-email\""));

        owner.revoke().await;
        for path in ["/", BOARD] {
            let (status, _, body) = fixture.send(fixture.open(path, true)).await;
            assert_eq!(status, StatusCode::SEE_OTHER);
            assert!(!String::from_utf8(body).unwrap().contains("hub-account"));
        }
        let (status, reply) = fixture
            .call("resources/read", json!({"uri":"ui://fixture/board.html"}))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!reply.contains("example.test"));
    })
    .await
    .expect("account label deadline");
}

#[tokio::test]
async fn only_admitted_full_application_entries_redirect_to_the_registered_root() {
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        let db = crate::test_store::TestDb::new().await;
        let (fixture, _owner) = Fixture::start(&db).await;
        let mut registration =
            crate::test_catalog::registered_server("neighbor", "https://upstream.example/mcp");
        registration.surfaces = Some(veoveo_hub_sdk::registration::SurfacesDeclaration {
            public_routes: Vec::new(),
            app_origin: true,
            viewer: None,
            content: None,
        });
        fixture
            .catalog
            .replace_registrations(crate::registration::RegistrationSnapshot::new([
                registration,
            ]));

        let home = fixture.send(fixture.open("/", true)).await;
        let html = String::from_utf8(home.2).unwrap();
        assert!(html.contains("href=\"https://neighbor.apps.veoveo.example/\""));
        assert!(html.contains("href=\"/apps/fixture/board.html\""));
        assert!(!html.contains("href=\"/apps/neighbor/workspace\""));
        assert!(!html.contains("malformed"));
        assert!(!html.contains("missing"));
        assert!(!html.contains("repeated"));

        let (status, _, body) = fixture.send(fixture.open(BOARD, true)).await;
        assert_eq!(status, StatusCode::OK);
        let host = String::from_utf8(body).unwrap();
        assert!(
            host.contains(r#""/apps/neighbor/workspace":"https://neighbor.apps.veoveo.example/""#)
        );
        assert!(!host.contains(r#""/apps/fixture/other.html":"#));
        assert!(!host.contains("elsewhere.example"));
        assert!(!host.contains("/apps/neighbor/malformed"));

        let (status, headers, body) = fixture
            .send(fixture.open("/apps/neighbor/workspace?file=a%2fb&tick=0", true))
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(
            headers[header::LOCATION],
            "https://neighbor.apps.veoveo.example/?file=a%2fb&tick=0"
        );
        assert_eq!(headers[header::CACHE_CONTROL], "private, no-store");
        assert!(body.is_empty(), "the bookmark runs no intermediary App");

        for (path, expected) in [
            ("/apps/neighbor/absent", StatusCode::NOT_FOUND),
            ("/apps/neighbor/%77orkspace", StatusCode::NOT_FOUND),
            ("/apps/neighbor/repeated", StatusCode::NOT_FOUND),
            ("/apps/neighbor/malformed", StatusCode::BAD_GATEWAY),
            ("/apps/missing/workspace", StatusCode::BAD_GATEWAY),
        ] {
            let (status, headers, _) = fixture.send(fixture.open(path, true)).await;
            assert_eq!(status, expected, "{path}");
            assert!(!headers.contains_key(header::LOCATION));
        }
        for length in [2048, 3072] {
            let refused_long = format!("/apps/neighbor/workspace?file={}", "a".repeat(length));
            let (status, headers, _) = fixture.send(fixture.open(&refused_long, true)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(!headers.contains_key(header::LOCATION));
        }
        assert!(
            fixture
                .received()
                .iter()
                .all(|request| request.method == "resources/list")
        );
    })
    .await
    .expect("the test finished in time");
}

#[tokio::test]
async fn the_bridge_reaches_only_the_apps_own_linked_tools_and_resources_as_the_person() {
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        let db = crate::test_store::TestDb::new().await;
        let (fixture, owner) = Fixture::start(&db).await;

        // A linked tool, by the server's own name, is called by its catalog name.
        let (status, text) = fixture.call("tools/call", json!({"name": "move", "arguments": {"to": 3}})).await;
        assert_eq!(status, StatusCode::OK);
        let answer = response(&text);
        assert_eq!(answer["result"]["structuredContent"]["called"], "fixture__move");
        assert!(text.contains("\"largest\":18446744073709551615"), "integers reach the host exactly: {text}");
        // It is the one request sent, and it names its App, by which the Hub's call path
        // admits it: no read of any catalog comes first.
        let sent = fixture.received();
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0].method, "tools/call");
        assert_eq!(sent[0].name.as_deref(), Some("fixture__move"));
        assert_eq!(sent[0].params["arguments"], json!({"to": 3}));
        assert_eq!(sent[0].caller.as_deref(), Some("ui://fixture/board.html"));

        // Whatever a view writes stays under its own server's slug.
        for name in ["play", "neighbor__play", "fixture__move"] {
            fixture.call("tools/call", json!({"name": name})).await;
            let sent = fixture.received();
            assert_eq!(sent[0].name.as_deref(), Some(format!("fixture__{name}").as_str()));
        }
        let (_, text) = fixture.call("tools/call", json!({})).await;
        assert_eq!(response(&text)["error"]["code"], -32602);
        assert!(fixture.received().is_empty(), "a call that names no tool reaches nothing");

        // The App's own server's resources travel unchanged, queries included.
        for uri in ["fixture://events?cursor=eyJhZnRlciI6MX0%3D", "ui://fixture/board.html"] {
            let (_, text) = fixture.call("resources/read", json!({"uri": uri})).await;
            assert_eq!(response(&text)["result"]["contents"][0]["uri"], uri);
            let sent = fixture.received();
            assert_eq!(sent.len(), 1, "a read is the one request sent: {sent:?}");
            assert_eq!(sent[0].params["uri"], uri);
            assert_eq!(sent[0].name.as_deref(), Some(uri));
            assert_eq!(sent[0].caller, None);
        }
        for uri in ["neighbor://items/1", "ui://neighbor/board.html"] {
            let (_, text) = fixture.call("resources/read", json!({"uri": uri})).await;
            assert_eq!(response(&text)["error"]["code"], -32602, "{uri}");
            assert!(fixture.received().is_empty(), "{uri}");
        }

        // A Task request is the person's own; its error passes unchanged.
        let (_, text) = fixture.call("tasks/get", json!({"taskId": "task-1"})).await;
        assert_eq!(
            response(&text)["error"],
            json!({"code": -32602, "message": "unknown Task", "data": {"taskId": "task-1"}})
        );
        assert_eq!(fixture.received().last().unwrap().name.as_deref(), Some("task-1"));

        // The view lists its own server's resources from the person's catalog, every page
        // of it: a linked server's under exactly the person's links, and its Apps.
        fixture.received();
        let (status, text) = fixture.call("resources/list", json!({})).await;
        assert_eq!(status, StatusCode::OK);
        let answer = response(&text);
        let listed: Vec<&str> = answer["result"]["resources"]
            .as_array()
            .unwrap_or_else(|| panic!("{text}"))
            .iter()
            .map(|resource| resource["uri"].as_str().unwrap())
            .collect();
        assert_eq!(
            listed,
            [
                "ui://fixture/board.html",
                "fixture://team-a/status",
                "ui://fixture/other.html",
                "ui://fixture/framing.html",
                "ui://fixture/plain.html",
                "fixture://team-b/status",
            ]
        );
        assert!(answer["result"].get("nextCursor").is_none(), "{text}");
        assert_eq!(answer["result"]["resources"][0]["mimeType"], "text/html;profile=mcp-app");
        let sent: Vec<String> = fixture.received().into_iter().map(|r| r.method).collect();
        assert_eq!(sent, ["resources/list", "resources/list"]);

        // Methods the bridge does not serve.
        for method in ["tools/list", "resources/templates/list", "ui/initialize", "ui/notifications/resource-updated"] {
            let (_, text) = fixture.call(method, json!({})).await;
            assert_eq!(response(&text)["error"]["code"], -32601, "{method}");
        }
        fixture.received();
        let (_, text) = fixture.call("ping", json!({})).await;
        assert_eq!(response(&text)["result"], json!({}));
        assert!(fixture.received().is_empty(), "a ping reads nothing");

        // Only the host page's origin, with a session, sends one bounded request.
        let body = || json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string();
        assert_eq!(fixture.send(fixture.bridge(None, body())).await.0, StatusCode::FORBIDDEN);
        assert_eq!(fixture.send(fixture.bridge(Some(SANDBOX), body())).await.0, StatusCode::FORBIDDEN);
        assert_eq!(fixture.send(fixture.bridge(Some("null"), body())).await.0, StatusCode::FORBIDDEN);
        let anonymous = axum::http::Request::post(BOARD)
            .header(header::ORIGIN, HOST)
            .body(Body::from(body()))
            .unwrap();
        assert_eq!(fixture.send(anonymous).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(fixture.send(fixture.bridge(Some(HOST), "[]")).await.0, StatusCode::BAD_REQUEST);
        let large = json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"pad": "x".repeat(300 * 1024)}});
        assert_eq!(
            fixture.send(fixture.bridge(Some(HOST), large.to_string())).await.0,
            StatusCode::PAYLOAD_TOO_LARGE
        );

        // A revoked session no longer authenticates the bridge or opens the App.
        owner.revoke().await;
        assert_eq!(fixture.call("ping", json!({})).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(fixture.send(fixture.open(BOARD, true)).await.0, StatusCode::SEE_OTHER);
    })
    .await
    .expect("App bridge deadline");
}

/// The data of the stream's next event, past its comments; None once it ends.
async fn next_event(events: &mut sse_stream::SseStream<Body>) -> Option<String> {
    use futures::StreamExt as _;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            match events.next().await {
                Some(Ok(event)) => {
                    if let Some(data) = event.data {
                        return Some(data);
                    }
                }
                Some(Err(error)) => panic!("the listen's stream broke: {error}"),
                None => return None,
            }
        }
    })
    .await
    .expect("the listen's next event")
}

/// The listen's open stream, from its response.
fn stream(response: Response) -> sse_stream::SseStream<Body> {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/event-stream"
    );
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "private, no-store"
    );
    sse_stream::SseStream::new(response.into_body())
}

#[tokio::test]
async fn a_listen_relays_its_servers_own_messages_unchanged_and_ends_with_the_view() {
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        let db = crate::test_store::TestDb::new().await;
        let (fixture, _owner) = Fixture::start(&db).await;

        // The acknowledgement and an update reach the page as the server sent them.
        let uri = "fixture://events?cursor=eyJhZnRlciI6MX0%3D";
        let notifications = json!({"resourceSubscriptions": [uri]});
        let mut events = stream(fixture.listen("listen-1", notifications.clone()).await);
        let sent = fixture.sent.lock().unwrap().clone();
        assert_eq!(
            next_event(&mut events).await.as_deref(),
            Some(sent[0].as_str())
        );
        assert_eq!(
            next_event(&mut events).await.as_deref(),
            Some(sent[1].as_str())
        );
        let update: Value = serde_json::from_str(&sent[1]).unwrap();
        assert_eq!(update["method"], "notifications/resources/updated");
        assert_eq!(update["params"]["uri"], uri);
        assert_eq!(
            update["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"], "listen-1",
            "the in-process listen carries the view's own id"
        );
        let listen = fixture
            .received()
            .into_iter()
            .find(|received| received.method == "subscriptions/listen")
            .unwrap();
        assert_eq!(listen.params["notifications"], notifications);

        // The page aborting its fetch ends the listen at the endpoint.
        drop(events);
        fixture.closed(1).await;

        // A listen the endpoint ends delivers its final response and ends with it.
        let mut events = stream(
            fixture
                .listen(
                    "listen-2",
                    json!({"resourceSubscriptions": ["fixture://ending"]}),
                )
                .await,
        );
        assert!(
            next_event(&mut events)
                .await
                .unwrap()
                .contains("notifications/subscriptions/acknowledged")
        );
        let last: Value = serde_json::from_str(&next_event(&mut events).await.unwrap()).unwrap();
        assert_eq!(last["id"], "listen-2");
        assert!(last["result"].is_object());
        assert_eq!(
            next_event(&mut events).await,
            None,
            "nothing follows the final response"
        );
        fixture.closed(2).await;

        // Another server's resource, list changes or Tasks reach no server.
        fixture.received();
        for notifications in [
            json!({"resourceSubscriptions": ["fixture://events", "neighbor://events"]}),
            json!({"resourceSubscriptions": ["ui://neighbor/board.html"]}),
            json!({"resourceSubscriptions": ["fixture://events"], "resourcesListChanged": true}),
            json!({"taskIds": ["task-1"]}),
            json!({"resourceSubscriptions": []}),
        ] {
            let response = fixture.listen("listen-3", notifications.clone()).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let answer: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(answer["id"], "listen-3");
            assert_eq!(answer["error"]["code"], -32602, "{notifications}");
            assert!(
                fixture
                    .received()
                    .iter()
                    .all(|received| received.method != "subscriptions/listen"),
                "{notifications} reached no server"
            );
        }
    })
    .await
    .expect("App listen deadline");
}

#[tokio::test]
async fn a_session_holds_its_ceiling_of_listens_and_its_end_closes_them() {
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        let db = crate::test_store::TestDb::new().await;
        let (fixture, owner) = Fixture::start(&db).await;
        let notifications = || json!({"resourceSubscriptions": ["fixture://events"]});

        // The session's ceiling refuses one listen more, until one ends.
        let first = stream(fixture.listen("first", notifications()).await);
        let mut second = stream(fixture.listen("second", notifications()).await);
        let refused = fixture.listen("third", notifications()).await;
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        let listens = fixture
            .received()
            .into_iter()
            .filter(|received| received.method == "subscriptions/listen")
            .count();
        assert_eq!(listens, 2, "the refused listen reached no server");
        drop(first);
        fixture.closed(1).await;
        let mut third = stream(fixture.listen("third", notifications()).await);

        // The session's end closes every open listen, each with an error naming it.
        for events in [&mut second, &mut third] {
            assert!(next_event(events).await.unwrap().contains("acknowledged"));
            assert!(next_event(events).await.unwrap().contains("resources/updated"));
        }
        owner.revoke().await;
        for (id, events) in [("second", &mut second), ("third", &mut third)] {
            let ended: Value = serde_json::from_str(&next_event(events).await.unwrap()).unwrap();
            assert_eq!(
                ended,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32603, "message": "The browser session ended; sign in to listen again."}
                })
            );
            assert_eq!(next_event(events).await, None);
        }
        fixture.closed(3).await;
        assert_eq!(
            fixture.listen("fourth", notifications()).await.status(),
            StatusCode::UNAUTHORIZED
        );
    })
    .await
    .expect("App listen ceiling deadline");
}

/// What a server behind its app origin saw of each request.
#[derive(Debug, Clone)]
struct OriginSeen {
    path: String,
    host: String,
    authorization: Option<String>,
    cookie: Option<String>,
}

/// A server that records what reaches it and tries to set the Hub's cookie beside its own.
async fn origin_server() -> (String, Arc<Mutex<Vec<OriginSeen>>>) {
    let seen: Arc<Mutex<Vec<OriginSeen>>> = Arc::default();
    let recorded = seen.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().fallback(move |request: Request| {
        let recorded = recorded.clone();
        async move {
            let header = |name| {
                request
                    .headers()
                    .get(name)
                    .and_then(|value: &axum::http::HeaderValue| value.to_str().ok())
                    .map(str::to_owned)
            };
            recorded.lock().unwrap().push(OriginSeen {
                path: request.uri().to_string(),
                host: header(header::HOST).unwrap_or_default(),
                authorization: header(header::AUTHORIZATION),
                cookie: header(header::COOKIE),
            });
            (
                [
                    (header::SET_COOKIE, "__Host-veoveo-app=stolen; Path=/"),
                    (header::SET_COOKIE, "editor=own; Path=/"),
                ],
                "served by the app",
            )
        }
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{address}/beacon/mcp"), seen)
}

/// The value of `name` among a response's `Set-Cookie` fields.
fn set_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|value| {
            value
                .split(';')
                .next()
                .and_then(|pair| pair.split_once('='))
                .filter(|(key, _)| *key == name)
                .map(|(_, value)| value.to_owned())
        })
}

#[tokio::test]
async fn an_app_origin_signs_the_person_in_through_the_issuer_and_forwards_as_them() {
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        use veoveo_hub_sdk::registration::{
            AuthorizationDeclaration, Requirements, RouteAccess, SurfacesDeclaration,
        };
        let db = crate::test_store::TestDb::new().await;
        let (fixture, _owner) = Fixture::start(&db).await;
        let (endpoint, seen) = origin_server().await;
        let register =
            |access: RouteAccess| {
                let mut server = crate::test_catalog::registered_server("beacon", &endpoint);
                server.surfaces = Some(SurfacesDeclaration {
                    public_routes: Vec::new(),
                    app_origin: true,
                    viewer: None,
                    content: None,
                });
                server.authorization = Arc::new(AuthorizationDeclaration {
                    permissions: Vec::new(),
                    requirements: Requirements {
                        app_origin: Some(access),
                        ..Default::default()
                    },
                    uses: Vec::new(),
                    calls_hub: false,
                });
                server.branch = Some(crate::execution::BranchName::parse("main").unwrap());
                let mut other = server.clone();
                other.deployment = veoveo_types::DeploymentId::new();
                other.branch = Some(crate::execution::BranchName::parse("other").unwrap());
                other.authorization = Arc::new(AuthorizationDeclaration {
                    permissions: Vec::new(),
                    requirements: Requirements {
                        app_origin: Some(RouteAccess::Permission(
                            veoveo_types::PermissionName::parse("beacon.editor.use").unwrap(),
                        )),
                        ..Default::default()
                    },
                    uses: Vec::new(),
                    calls_hub: false,
                });
                fixture.catalog.replace_registrations(
                    crate::registration::RegistrationSnapshot::new([server, other]),
                );
            };
        register(RouteAccess::Authenticated);
        // Two live branches share one slug. The actual selected branch owns both
        // the issuer entry decision and every subsequent origin request.
        let owner = veoveo_types::PrincipalId::parse("https://identity.example#alice").unwrap();
        let slug = veoveo_types::ServerSlug::parse("beacon").unwrap();
        fixture
            .hub
            .hub_store()
            .select(
                &owner,
                &slug,
                &crate::execution::BranchName::parse("main").unwrap(),
            )
            .await
            .unwrap();
        let origins = AppOrigins::new(HOST, SANDBOX.parse().unwrap()).unwrap();
        let issuer = veoveo_hub_sdk::HubInternalTokenIssuer::new(
            veoveo_hub_sdk::TokenIssuer::parse(HOST).unwrap(),
            veoveo_hub_sdk::HubInternalSigningKey::new(
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, SIGNING_KEY)
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let servers = super::ServerOrigins::new(
            fixture.catalog.clone(),
            fixture.hub.clone(),
            origins.clone(),
            profile_authentication(&fixture.hub, &fixture.catalog),
            issuer,
            crate::HubUpstreamHttpClientPool::new(),
        );
        // The entry is on the issuer's listener, the origins on the Apps listener.
        let entry = servers
            .clone()
            .entry_router()
            .layer(axum::middleware::from_fn(
                crate::request_observation::observe_request,
            ));
        let listener = super::SandboxProxy::new(origins, Some(servers), None)
            .router()
            .layer(axum::middleware::from_fn(
                crate::request_observation::observe_request,
            ));
        let enter = |path: &str, signed_in: bool| {
            let entry = entry.clone();
            let request = fixture.open(path, signed_in);
            async move {
                let response = entry.oneshot(request).await.unwrap();
                (response.status(), response.headers().clone())
            }
        };
        let on_origin = |path: &str, cookies: &[(&str, &str)], navigate: bool| {
            let mut request = axum::http::Request::get(path)
                .header("x-forwarded-host", "beacon.apps.veoveo.example");
            if navigate {
                request = request
                    .header("sec-fetch-mode", "navigate")
                    .header("sec-fetch-dest", "document");
            }
            if !cookies.is_empty() {
                let cookie: Vec<String> = cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
                request = request.header(header::COOKIE, cookie.join("; "));
            }
            request.body(Body::empty()).unwrap()
        };
        let send = |request: axum::http::Request<Body>| {
            let listener = listener.clone();
            async move {
                let response = listener.oneshot(request).await.unwrap();
                let status = response.status();
                let headers = response.headers().clone();
                let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                (status, headers, String::from_utf8_lossy(&body).into_owned())
            }
        };

        // Without a session, a page load goes to the issuer with new state; a fetch is
        // refused. Neither the sandbox origin nor an undeclared origin serves an editor.
        let (status, headers, _) = send(on_origin("/editor?id=7", &[], true)).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let state = set_cookie(&headers, "__Host-veoveo-app-state").unwrap();
        let entry = headers[header::LOCATION].to_str().unwrap().to_owned();
        let expected = format!(
            "{HOST}/app-origins/beacon?path=%2Feditor%3Fid%3D7&state={}",
            urlencoding(&super::server_origin::tests_digest(&state))
        );
        assert_eq!(entry, expected);
        let (status, _, _) = send(on_origin("/editor", &[], false)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        for host in [
            "sandbox.apps.veoveo.example",
            "elsewhere.apps.veoveo.example",
        ] {
            let request = axum::http::Request::get("/editor")
                .header("x-forwarded-host", host)
                .body(Body::empty())
                .unwrap();
            assert_eq!(send(request).await.0, StatusCode::NOT_FOUND, "{host}");
        }

        // On the issuer, the signed-in person gets a code for that browser's state.
        let entry_path = entry.trim_start_matches(HOST);
        let (status, headers) = enter(entry_path, true).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let redeem = headers[header::LOCATION].to_str().unwrap().to_owned();
        let session_path = redeem
            .strip_prefix("https://beacon.apps.veoveo.example")
            .unwrap()
            .to_owned();
        assert!(session_path.starts_with("/_veoveo/session?code="));
        // Signed out, the entry signs in first and comes back to itself.
        let (status, headers) = enter(entry_path, false).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(headers[header::LOCATION], "/computer");

        // Another browser, without the state, cannot redeem the code; this one can, once.
        let other = "0".repeat(64);
        let (status, _, _) = send(on_origin(
            &session_path,
            &[("__Host-veoveo-app-state", &other)],
            true,
        ))
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, headers, _) = send(on_origin(
            &session_path,
            &[("__Host-veoveo-app-state", &state)],
            true,
        ))
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(headers[header::LOCATION], "/editor?id=7");
        let session = set_cookie(&headers, "__Host-veoveo-app").unwrap();
        assert_eq!(
            set_cookie(&headers, "__Host-veoveo-app-state").as_deref(),
            Some("")
        );
        let (status, _, _) = send(on_origin(
            &session_path,
            &[("__Host-veoveo-app-state", &state)],
            true,
        ))
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "a code is redeemed once");

        // With the session, requests reach the server as the person, with a forwarded
        // token, the app origin's host and the application's own cookies only.
        let (status, headers, body) = send(on_origin(
            "/editor?id=7",
            &[("__Host-veoveo-app", &session), ("editor", "own")],
            false,
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, "served by the app");
        let set: Vec<_> = headers.get_all(header::SET_COOKIE).iter().collect();
        assert_eq!(set, ["editor=own; Path=/"], "the app sets no Hub cookie");
        let request = seen.lock().unwrap().pop().unwrap();
        assert_eq!(request.path, "/editor?id=7");
        assert_eq!(request.host, "beacon.apps.veoveo.example");
        assert_eq!(request.cookie.as_deref(), Some("editor=own"));
        let bearer = request.authorization.unwrap();
        let token = bearer.strip_prefix("Bearer ").unwrap();
        let claims: Value = serde_json::from_slice(
            &base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                token.split('.').nth(1).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["aud"], endpoint.as_str());
        assert!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap() <= 60);

        // A session for one app origin opens no other.
        let request = axum::http::Request::get("/editor")
            .header("x-forwarded-host", "neighbor.apps.veoveo.example")
            .header(header::COOKIE, format!("__Host-veoveo-app={session}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(send(request).await.0, StatusCode::NOT_FOUND);

        // An explicitly selected unauthorized sibling borrows no authority from main.
        fixture
            .hub
            .hub_store()
            .select(
                &owner,
                &slug,
                &crate::execution::BranchName::parse("other").unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enter(entry_path, true).await.0, StatusCode::FORBIDDEN);
        assert_eq!(
            send(on_origin(
                "/editor",
                &[("__Host-veoveo-app", &session)],
                false
            ))
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert!(seen.lock().unwrap().is_empty());
        fixture
            .hub
            .hub_store()
            .select(
                &owner,
                &slug,
                &crate::execution::BranchName::parse("main").unwrap(),
            )
            .await
            .unwrap();

        // Once the server's requirement is a permission the person lacks, both the entry
        // and every request are refused.
        register(RouteAccess::Permission(
            veoveo_types::PermissionName::parse("beacon.editor.use").unwrap(),
        ));
        let (status, _) = enter(entry_path, true).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = send(on_origin(
            "/editor",
            &[("__Host-veoveo-app", &session)],
            false,
        ))
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            seen.lock().unwrap().is_empty(),
            "nothing refused reaches the server"
        );
    })
    .await
    .expect("app origin deadline");
}

fn urlencoding(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// A server behind its app origin with a WebSocket that echoes text, `/socket`, an answer
/// that streams a line every 50 ms until its reader goes, `/events`, and a page elsewhere.
/// It keeps the `Authorization` of each request it is sent.
async fn live_server() -> (String, Arc<Mutex<Vec<String>>>) {
    use axum::extract::ws::{Message, WebSocketUpgrade};
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let recorded = seen.clone();
    let record = move |headers: &HeaderMap| {
        if let Some(value) = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
        {
            recorded.lock().unwrap().push(value.to_owned());
        }
    };
    let socket_record = record.clone();
    let events_record = record.clone();
    let app = Router::new()
        .route(
            "/socket",
            axum::routing::get(move |headers: HeaderMap, upgrade: WebSocketUpgrade| {
                socket_record(&headers);
                async move {
                    upgrade.on_upgrade(|mut socket| async move {
                        while let Some(Ok(message)) = socket.recv().await {
                            if let Message::Text(text) = message
                                && socket.send(Message::Text(text)).await.is_err()
                            {
                                break;
                            }
                        }
                    })
                }
            }),
        )
        .route(
            "/events",
            axum::routing::get(move |headers: HeaderMap| {
                events_record(&headers);
                async move {
                    let lines = futures::stream::unfold(0_u64, |line| async move {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        Some((
                            Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(format!(
                                "line {line}\n"
                            ))),
                            line + 1,
                        ))
                    });
                    Body::from_stream(lines)
                }
            }),
        )
        .fallback(move |request: Request| {
            record(request.headers());
            async move { "served by the app" }
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{address}/beacon/mcp"), seen)
}

/// One WebSocket opening on the Hub's Apps listener at `address`, with `headers` beside the
/// handshake's own: the joined connection, or the status that refused it.
async fn open_socket(
    address: std::net::SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>, StatusCode> {
    let stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection.with_upgrades());
    let mut request = axum::http::Request::get(path)
        .header(header::HOST, "beacon.apps.veoveo.example")
        .header("x-forwarded-host", "beacon.apps.veoveo.example")
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = sender
        .send_request(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    if response.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Err(response.status());
    }
    assert_eq!(
        response.headers()["sec-websocket-accept"],
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        "the server's handshake answer reaches the browser unchanged"
    );
    Ok(hyper_util::rt::TokioIo::new(
        hyper::upgrade::on(response).await.unwrap(),
    ))
}

/// Send one masked text frame and read the server's one unmasked text frame back.
async fn echo(
    socket: &mut hyper_util::rt::TokioIo<hyper::upgrade::Upgraded>,
    text: &str,
) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mask = [0x37_u8, 0xfa, 0x21, 0x3d];
    let mut frame = vec![0x81, 0x80 | u8::try_from(text.len()).unwrap()];
    frame.extend_from_slice(&mask);
    frame.extend(text.bytes().enumerate().map(|(i, byte)| byte ^ mask[i % 4]));
    socket.write_all(&frame).await.unwrap();
    let mut head = [0_u8; 2];
    socket.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x81, "one final text frame");
    let mut payload = vec![0_u8; usize::from(head[1] & 0x7f)];
    socket.read_exact(&mut payload).await.unwrap();
    String::from_utf8(payload).unwrap()
}

#[tokio::test]
async fn an_app_origin_carries_websockets_and_streams_only_while_the_person_is_admitted() {
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        use tokio::io::AsyncReadExt as _;
        use veoveo_hub_sdk::registration::{
            AuthorizationDeclaration, Requirements, RouteAccess, SurfacesDeclaration,
        };
        let db = crate::test_store::TestDb::new().await;
        let (fixture, owner) = Fixture::start(&db).await;
        let (endpoint, seen) = live_server().await;
        let mut server = crate::test_catalog::registered_server("beacon", &endpoint);
        server.surfaces = Some(SurfacesDeclaration {
            public_routes: Vec::new(),
            app_origin: true,
            viewer: None,
            content: None,
        });
        server.authorization = Arc::new(AuthorizationDeclaration {
            permissions: Vec::new(),
            requirements: Requirements {
                app_origin: Some(RouteAccess::Authenticated),
                ..Default::default()
            },
            uses: Vec::new(),
            calls_hub: false,
        });
        fixture
            .catalog
            .replace_registrations(crate::registration::RegistrationSnapshot::new([server]));
        let origins = AppOrigins::new(HOST, SANDBOX.parse().unwrap()).unwrap();
        let issuer = veoveo_hub_sdk::HubInternalTokenIssuer::new(
            veoveo_hub_sdk::TokenIssuer::parse(HOST).unwrap(),
            veoveo_hub_sdk::HubInternalSigningKey::new(
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, SIGNING_KEY)
                    .unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        let servers = super::ServerOrigins::new(
            fixture.catalog.clone(),
            fixture.hub.clone(),
            origins.clone(),
            profile_authentication(&fixture.hub, &fixture.catalog),
            issuer,
            crate::HubUpstreamHttpClientPool::new(),
        )
        .with_limits(super::OriginLimits {
            websockets: 2,
            recheck: std::time::Duration::from_millis(100),
        });
        let entry = servers.clone().entry_router();
        let apps = super::SandboxProxy::new(origins, Some(servers), None)
            .router()
            .layer(axum::middleware::from_fn(
                crate::request_observation::observe_request,
            ));
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let served = apps.clone();
        tokio::spawn(async move { axum::serve(tcp, served).await.unwrap() });

        // A session on the app origin, as a browser gets one.
        let page = axum::http::Request::get("/")
            .header("x-forwarded-host", "beacon.apps.veoveo.example")
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-dest", "document")
            .body(Body::empty())
            .unwrap();
        let response = apps.clone().oneshot(page).await.unwrap();
        let state = set_cookie(response.headers(), "__Host-veoveo-app-state").unwrap();
        let location = response.headers()[header::LOCATION].to_str().unwrap();
        let response = entry
            .oneshot(fixture.open(location.trim_start_matches(HOST), true))
            .await
            .unwrap();
        let redeem = response.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .trim_start_matches("https://beacon.apps.veoveo.example")
            .to_owned();
        let response = apps
            .clone()
            .oneshot(
                axum::http::Request::get(redeem)
                    .header("x-forwarded-host", "beacon.apps.veoveo.example")
                    .header(header::COOKIE, format!("__Host-veoveo-app-state={state}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let session = set_cookie(response.headers(), "__Host-veoveo-app").unwrap();
        let cookie = format!("__Host-veoveo-app={session}");
        const ORIGIN: &str = "https://beacon.apps.veoveo.example";

        // With the session, a WebSocket opens only from the app's own origin.
        for origin in [None, Some("https://neighbor.apps.veoveo.example")] {
            let mut headers = vec![("cookie", cookie.as_str())];
            if let Some(origin) = origin {
                headers.push(("origin", origin));
            }
            assert_eq!(
                open_socket(address, "/socket", &headers).await.err(),
                Some(StatusCode::FORBIDDEN),
                "{origin:?}"
            );
        }
        assert!(
            seen.lock().unwrap().is_empty(),
            "a refused opening reaches nothing"
        );
        let mut socket = open_socket(
            address,
            "/socket",
            &[("cookie", &cookie), ("origin", ORIGIN)],
        )
        .await
        .unwrap();
        assert_eq!(echo(&mut socket, "hello").await, "hello");
        let forwarded = seen.lock().unwrap().pop().unwrap();
        assert!(
            forwarded.starts_with("Bearer "),
            "the server learns who opened it"
        );
        assert!(!forwarded.contains(&session));

        // A program with a bearer of the person's profile needs no session and no origin;
        // a token for no profile here is refused.
        let catalog = fixture.catalog.current();
        let config = catalog
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.computers.as_ref())
            .map(|computers| computers.config().clone())
            .unwrap();
        let digest =
            veoveo_types::Sha256Digest::parse(super::server_origin::tests_digest(&session))
                .unwrap();
        let browser = fixture
            .hub
            .app_origin_browser_session(
                &catalog,
                &config,
                &digest,
                &veoveo_types::ServerSlug::parse("beacon").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let token = super::bridge::family_bearer(&fixture.hub, &catalog, &config, &browser, 60)
            .await
            .unwrap()
            .access_token;
        let with_bearer = |token: &str| {
            axum::http::Request::get("/editor")
                .header("x-forwarded-host", "beacon.apps.veoveo.example")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };
        let response = apps.clone().oneshot(with_bearer(&token)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let forwarded = seen.lock().unwrap().pop().unwrap();
        assert!(
            !forwarded.contains(&token),
            "the person's own token stays at the Hub"
        );
        let elsewhere = format!(
            "e30.{}.c2ln",
            base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                br#"{"aud":"https://elsewhere.example/mcp/local"}"#
            )
        );
        let response = apps.clone().oneshot(with_bearer(&elsewhere)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        // A program's WebSocket, opened with a bearer of the person's family that lives
        // two seconds, stays open past that token while the family is live: the program
        // renews its token in the family, and the connection cannot take the new one.
        let short = super::bridge::family_bearer(&fixture.hub, &catalog, &config, &browser, 2)
            .await
            .unwrap()
            .access_token;
        let authorization = format!("Bearer {short}");
        let mut program = open_socket(address, "/socket", &[("authorization", &authorization)])
            .await
            .unwrap();
        assert_eq!(echo(&mut program, "pose 1").await, "pose 1");
        // The server's two places are taken while both are open.
        assert_eq!(
            open_socket(
                address,
                "/socket",
                &[("cookie", &cookie), ("origin", ORIGIN)]
            )
            .await
            .err(),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
        tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
        assert_eq!(
            echo(&mut program, "pose 2").await,
            "pose 2",
            "the connection outlives its opening's token"
        );

        // An answer still streaming, and the open WebSocket, end with the session.
        let http = reqwest::Client::new();
        let events = http
            .get(format!("http://{address}/events"))
            .header("x-forwarded-host", "beacon.apps.veoveo.example")
            .header(header::COOKIE, &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(events.status(), StatusCode::OK);
        let mut lines = events.bytes_stream();
        use futures::StreamExt as _;
        assert!(lines.next().await.unwrap().unwrap().starts_with(b"line 0"));
        owner.revoke().await;
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match lines.next().await {
                    Some(Ok(_)) => continue,
                    Some(Err(_)) => break true,
                    None => break false,
                }
            }
        })
        .await
        .expect("the stream ends within a few re-admissions");
        assert!(
            ended,
            "a stream cut by the Hub ends in an error, not as complete"
        );
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            socket.read_to_end(&mut rest),
        )
        .await
        .expect("the WebSocket closes within a few re-admissions");
        assert!(closed.is_err() || rest.is_empty(), "nothing more arrives");
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            program.read_to_end(&mut rest),
        )
        .await
        .expect("the program's WebSocket closes with the family");
        assert!(closed.is_err() || rest.is_empty(), "nothing more arrives");
        assert_eq!(
            open_socket(
                address,
                "/socket",
                &[("cookie", &cookie), ("origin", ORIGIN)]
            )
            .await
            .err(),
            Some(StatusCode::UNAUTHORIZED),
            "an ended session opens nothing"
        );
    })
    .await
    .expect("app origin connection deadline");
}

#[tokio::test]
async fn live_catalog_entrypoints_require_same_origin_and_an_admitted_browser_session() {
    let db = crate::test_store::TestDb::new().await;
    let (fixture, _owner) = Fixture::start(&db).await;
    for path in [
        "/catalog/stream",
        "/catalog/changes",
        "/catalog/detail",
        "/catalog/description",
        "/catalog/contract",
        "/catalog/rhai",
        "/catalog/rhai/validate",
    ] {
        let cross_origin = axum::http::Request::post(path)
            .header(header::ORIGIN, "https://other.example")
            .header(
                header::COOKIE,
                format!("__Host-computer={}", fixture.cookie),
            )
            .body(Body::empty())
            .unwrap();
        let (status, headers, _) = fixture.send(cross_origin).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(headers[header::CACHE_CONTROL], "private, no-store");
        let no_session = axum::http::Request::post(path)
            .header(header::ORIGIN, HOST)
            .body(Body::from("{}"))
            .unwrap();
        let (status, headers, _) = fixture.send(no_session).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(headers[header::CACHE_CONTROL], "private, no-store");
    }
    assert!(fixture.received.lock().unwrap().is_empty());
}

/// Two synthetic upstream MCP peers, through the actual admitted Hub MCP
/// handler and the real browser-session/profile-authentication fixture.
#[tokio::test]
async fn catalog_stream_exposes_fast_detail_and_fences_a_withdrawn_held_peer() {
    use crate::registration::RegistrationSnapshot;
    use futures::StreamExt as _;
    use rmcp::{
        ServerHandler,
        model::{
            ErrorData, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
        },
        service::{RequestContext, RoleServer},
        transport::streamable_http_server::StreamableHttpService,
    };
    use std::time::Duration;
    use tokio::sync::Semaphore;

    #[derive(Clone)]
    struct Peer {
        barrier: Option<(Arc<Semaphore>, Arc<Semaphore>)>,
        description: &'static str,
    }
    impl ServerHandler for Peer {
        fn get_info(&self) -> ServerConfig {
            ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
        }
        async fn list_tools(
            &self,
            _: Option<PaginatedRequestParams>,
            _: RequestContext<RoleServer>,
        ) -> Result<ListToolsResult, ErrorData> {
            if let Some((barrier, entered)) = &self.barrier {
                entered.add_permits(1);
                let permit = barrier.acquire().await.unwrap();
                permit.forget();
            }
            let mut tool = Tool::new(
                "sample",
                self.description,
                Arc::new(serde_json::from_value(json!({"type":"object"})).unwrap()),
            );
            tool.output_schema = Some(Arc::new(
                serde_json::from_value(
                    json!({"type":"object","properties":{"answer":{"type":"string"}}}),
                )
                .unwrap(),
            ));
            Ok(ListToolsResult::with_all_items(vec![tool]))
        }
    }

    struct Serving(tokio::task::JoinHandle<()>);
    impl Drop for Serving {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    async fn peer(
        slug: &str,
        barrier: Option<(Arc<Semaphore>, Arc<Semaphore>)>,
        description: &'static str,
    ) -> (crate::registration::RegisteredServer, Serving) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/mcp", listener.local_addr().unwrap());
        let service = StreamableHttpService::new(
            move || {
                Ok(Peer {
                    barrier: barrier.clone(),
                    description,
                })
            },
            veoveo_hub_sdk::stateless_session_manager(),
            veoveo_hub_sdk::canonical_streamable_http_server_config(),
        );
        let router = Router::new().nest_service("/mcp", service);
        let serving = Serving(tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        }));
        let mut manifest = crate::test_catalog::registered_server(slug, &endpoint);
        Arc::make_mut(&mut manifest.authorization)
            .requirements
            .tools
            .insert(
                "sample".parse().unwrap(),
                veoveo_hub_sdk::registration::RouteAccess::Authenticated,
            );
        manifest.capabilities =
            crate::registration::ServerCapabilities::from_declaration(&manifest.authorization);
        (manifest, serving)
    }

    async fn event(
        stream: &mut (impl futures::Stream<Item = Result<axum::body::Bytes, axum::Error>> + Unpin),
    ) -> Value {
        let bytes = tokio::time::timeout(Duration::from_secs(15), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    tokio::time::timeout(Duration::from_secs(90), async {
        let _ = veoveo_hub_sdk::tls::install();
        let db = crate::test_store::TestDb::new().await;
        let owner = crate::computers::test_fixture::apps_owner(&db, catalog()).await;
        let barrier = Arc::new(Semaphore::new(0));
        let entered = Arc::new(Semaphore::new(0));
        let (slow, _slow) = peer("slow-catalog-fixture", Some((barrier.clone(), entered.clone())), "Held synthetic fixture").await;
        let (fast, _fast) = peer("fast-catalog-fixture", None, "Initial synthetic fixture").await;
        let catalog = HubCatalogHandle::new(Arc::new(owner.catalog.clone()));
        catalog.replace_registrations(RegistrationSnapshot::new([slow, fast.clone()]));
        let hub = owner.hub.clone();
        let root = crate::mcp::HubMcp::new(
            catalog.clone(), "operator".parse().unwrap(), hub.clone(),
            crate::test_catalog::token_issuer(), crate::mcp::HubUpstreamHttpClientPool::new(),
        );
        let mcp = Router::new().route("/mcp/{profile}", post({
            let catalog = catalog.clone();
            let hub = hub.clone();
            move |mut request: Request| {
                let catalog = catalog.clone();
                let hub = hub.clone();
                let root = root.clone();
                async move {
                    let mut subject = request.extensions().get::<crate::AuthenticatedSubject>().unwrap().clone();
                    let snapshot = catalog.snapshot();
                    let admitted = crate::execution::admit_execution(&hub, snapshot.catalog(), &mut subject).await.unwrap();
                    let client = subject.access_token.oauth_client_id.clone();
                    request.extensions_mut().insert(subject);
                    let selected = root.for_admission(&snapshot, admitted, client);
                    let service = StreamableHttpService::new(
                        move || Ok(selected.clone()),
                        veoveo_hub_sdk::stateless_session_manager(),
                        veoveo_hub_sdk::canonical_streamable_http_server_config().with_allowed_hosts(["veoveo.example".to_owned()]),
                    );
                    service.oneshot(request).await.unwrap().into_response()
                }
            }
        })).layer(axum::middleware::from_fn_with_state(profile_authentication(&hub, &catalog), crate::http::authenticate_profile));
        let router = AppsService::new(
            catalog.clone(), hub,
            AppOrigins::new(HOST, SANDBOX.parse().unwrap()).unwrap(),
            "veoveo.example", mcp, LIMITS,
        ).unwrap().router().layer(axum::middleware::from_fn(crate::request_observation::observe_request));
        let request = |path: &str, body: Body| axum::http::Request::post(path)
            .header(header::ORIGIN, HOST)
            .header(header::COOKIE, format!("__Host-computer={}", owner.cookie))
            .header(header::CONTENT_TYPE, "application/json")
            .body(body).unwrap();
        let started = std::time::Instant::now();
        let invalid_body = router.clone().oneshot(request("/catalog/changes", Body::from("{}"))).await.unwrap();
        assert_eq!(invalid_body.status(), StatusCode::BAD_REQUEST);
        let home = router.clone().oneshot(request("/catalog/changes", Body::empty())).await.unwrap();
        assert_eq!(home.status(), StatusCode::OK);
        assert_eq!(home.headers()[header::CACHE_CONTROL], "private, no-store");
        let mut notices = home.into_body().into_data_stream();
        assert_eq!(event(&mut notices).await, json!({"type":"refresh"}));
        let response = router.clone().oneshot(request("/catalog/stream", Body::empty())).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "private, no-store");
        let mut stream = response.into_body().into_data_stream();
        let reset = event(&mut stream).await;
        assert_eq!(reset["type"], "reset");
        let epoch = reset["epoch"].clone();
        let mut first_useful = None;
        let fast = loop {
            let next = event(&mut stream).await;
            assert_ne!(next["type"], "closed");
            if let Some(items) = next["items"].as_array()
                && let Some(item) = items.iter().find(|item| item["id"] == "fast-catalog-fixture__sample") {
                first_useful.get_or_insert_with(|| started.elapsed());
                if next["status"] == "complete" {
                    break json!({"epoch":epoch,"job":next["job"],"id":item["id"],"digest":item["digest"]});
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), entered.acquire()).await.unwrap().unwrap().forget();
        assert_eq!(barrier.available_permits(), 0);
        let detail_started = std::time::Instant::now();
        let detail = router.clone().oneshot(request("/catalog/detail", Body::from(fast.to_string()))).await.unwrap();
        assert_eq!(detail.status(), StatusCode::OK);
        let body = axum::body::to_bytes(detail.into_body(), 1024 * 1024).await.unwrap();
        let detail_value = serde_json::from_slice::<Value>(&body).unwrap();
        assert_eq!(detail_value["descriptor"]["name"], "fast-catalog-fixture__sample");
        assert_eq!(detail_value["descriptor"]["outputSchema"]["properties"]["answer"]["type"], "string");
        println!("catalog firstUsefulMs={} detailMs={} detailBytes={} detailSha384=sha384:{}",
            first_useful.unwrap().as_millis(), detail_started.elapsed().as_millis(), body.len(),
            hex::encode(sha2::Sha384::digest(&body)));
        let (replacement_peer, _replacement_peer) = peer("fast-catalog-fixture", None, "Replacement synthetic fixture").await;
        catalog.replace_registrations(RegistrationSnapshot::new([replacement_peer.clone()]));
        // The old peer is still held. No identifiers, capabilities or job
        // data are disclosed to Home, even across a withdrawal.
        loop {
            let notice = event(&mut notices).await;
            if notice == json!({"type":"refresh"}) { break; }
            assert_eq!(notice, json!({"type":"alive"}));
        }
        drop(notices);
        let replacement = loop {
            let next = event(&mut stream).await;
            if next["type"] == "reset" { break next; }
        };
        assert_ne!(replacement["epoch"], epoch);
        barrier.add_permits(1);
        let updated = loop {
            let next = event(&mut stream).await;
            assert_eq!(next["epoch"], replacement["epoch"]);
            assert!(!next.to_string().contains("slow-catalog-fixture__sample"));
            if next["status"] == "complete"
                && let Some(items) = next["items"].as_array()
                && let Some(item) = items.iter().find(|item| item["id"] == "fast-catalog-fixture__sample") {
                assert_eq!(item["description"], "Replacement synthetic fixture");
                assert_ne!(item["digest"], fast["digest"]);
                break json!({"epoch":replacement["epoch"],"job":next["job"],"id":item["id"],"digest":item["digest"]});
            }
        };
        let reopened = router.clone().oneshot(request("/catalog/detail", Body::from(updated.to_string()))).await.unwrap();
        assert_eq!(reopened.status(), StatusCode::OK);
        let body = axum::body::to_bytes(reopened.into_body(), 1024 * 1024).await.unwrap();
        let updated_detail = serde_json::from_slice::<Value>(&body).unwrap();
        assert_eq!(updated_detail["descriptor"]["description"], "Replacement synthetic fixture");
        assert_eq!(updated_detail["descriptor"]["outputSchema"]["properties"]["answer"]["type"], "string");
        println!("catalog replacementDetailBytes={} replacementDetailSha384=sha384:{}", body.len(), hex::encode(sha2::Sha384::digest(&body)));
        let stale = router.clone().oneshot(request("/catalog/detail", Body::from(fast.to_string()))).await.unwrap();
        assert_eq!(stale.status(), StatusCode::CONFLICT);
        let (restored_peer, _restored_peer) = peer("slow-catalog-fixture", None, "Restored synthetic fixture").await;
        catalog.replace_registrations(RegistrationSnapshot::new([replacement_peer, restored_peer]));
        let restored_epoch = loop {
            let next = event(&mut stream).await;
            if next["type"] == "reset" { break next["epoch"].clone(); }
            assert!(!next.to_string().contains("Held synthetic fixture"));
        };
        assert_ne!(restored_epoch, replacement["epoch"]);
        let restored = loop {
            let next = event(&mut stream).await;
            assert_eq!(next["epoch"], restored_epoch);
            assert!(!next.to_string().contains("Held synthetic fixture"));
            if next["status"] == "complete"
                && let Some(items) = next["items"].as_array()
                && let Some(item) = items.iter().find(|item| item["id"] == "slow-catalog-fixture__sample") {
                assert_eq!(item["description"], "Restored synthetic fixture");
                break json!({"epoch":restored_epoch,"job":next["job"],"id":item["id"],"digest":item["digest"]});
            }
        };
        let reopened = router.clone().oneshot(request("/catalog/detail", Body::from(restored.to_string()))).await.unwrap();
        assert_eq!(reopened.status(), StatusCode::OK);
        let body = axum::body::to_bytes(reopened.into_body(), 1024 * 1024).await.unwrap();
        let detail = serde_json::from_slice::<Value>(&body).unwrap();
        assert_eq!(detail["descriptor"]["description"], "Restored synthetic fixture");
        assert_eq!(detail["descriptor"]["outputSchema"]["properties"]["answer"]["type"], "string");
        println!("catalog restoredDetailBytes={} restoredDetailSha384=sha384:{}", body.len(), hex::encode(sha2::Sha384::digest(&body)));
        // A branch switch has no registration event. Start both streams
        // together so the first admission tick cannot mask a lost notice.
        drop(stream);
        let mut notices = router.clone().oneshot(request("/catalog/changes", Body::empty())).await.unwrap()
            .into_body().into_data_stream();
        assert_eq!(event(&mut notices).await, json!({"type":"refresh"}));
        let mut stream = router.clone().oneshot(request("/catalog/stream", Body::empty())).await.unwrap()
            .into_body().into_data_stream();
        assert_eq!(event(&mut stream).await["epoch"], restored_epoch);
        let generation = catalog.snapshot().generation();
        let principal = veoveo_types::PrincipalId::parse("https://identity.example#alice").unwrap();
        let slug = veoveo_types::ServerSlug::parse("slow-catalog-fixture").unwrap();
        let started = std::time::Instant::now();
        owner.hub.hub_store().select(&principal, &slug, &crate::execution::BranchName::parse("absent").unwrap()).await.unwrap();
        // Deliver the same scoped hint the database watcher publishes.
        let _ = owner.hub.selection_changes.send(principal.clone());
        tokio::time::timeout(Duration::from_secs(3), async {
            assert_eq!(event(&mut notices).await, json!({"type":"refresh"}));
            loop {
                let next = event(&mut stream).await;
                if next["type"] == "reset" {
                    assert_ne!(next["epoch"], restored_epoch);
                    break;
                }
            }
        }).await.expect("selection must reach Home and Catalog before periodic readmission");
        println!("browser selection refreshMs={}", started.elapsed().as_millis());
        assert_eq!(generation, catalog.snapshot().generation());
        let stale = router.clone().oneshot(request("/catalog/detail", Body::from(restored.to_string()))).await.unwrap();
        assert_eq!(stale.status(), StatusCode::CONFLICT);
        owner.hub.hub_store().clear_selection(&principal, &slug).await.unwrap();
        let _ = owner.hub.selection_changes.send(principal);
        assert_eq!(event(&mut notices).await, json!({"type":"refresh"}));
        loop {
            let next = event(&mut stream).await;
            if next["type"] == "reset" {
                assert_eq!(next["epoch"], restored_epoch);
                break;
            }
        }
        owner.revoke().await;
        let denied = router.oneshot(request("/catalog/detail", Body::from(restored.to_string()))).await.unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        loop {
            let next = event(&mut stream).await;
            if next["type"] == "closed" { break; }
            assert!(!next.to_string().contains("Held synthetic fixture"));
        }
    }).await.unwrap();
}

#[tokio::test]
async fn catalog_document_and_assets_are_private_page_and_static_content() {
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        let db = crate::test_store::TestDb::new().await;
        let (fixture, _owner) = Fixture::start(&db).await;
        let (status, headers, body) = fixture.send(fixture.open("/catalog", true)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CACHE_CONTROL], "private, no-store, no-transform");
        assert_eq!(headers[header::CONTENT_SECURITY_POLICY], "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
        let page = String::from_utf8(body).unwrap();
        assert!(page.contains("<bdi class=\"account-name\">Owner</bdi>"));
        for tab in ["capabilities", "contracts", "ontology"] {
            assert!(page.contains(&format!("id=\"tab-{tab}\"")));
        }
        for element in ["provider-overview","provider-cards","class-overview","class-content","class-provider"] {assert!(page.contains(&format!("id=\"{element}\"")));}
        assert!(!page.contains(&fixture.cookie));
        assert!(fixture.received().is_empty(), "the document itself does not consult MCP providers");

        for (attribute, extension, content_type) in [
            ("<script src=\"", "js", "text/javascript; charset=utf-8"),
            ("<link rel=\"stylesheet\" href=\"", "css", "text/css; charset=utf-8"),
        ] {
            let path = page.split_once(attribute).unwrap().1.split('"').next().unwrap();
            let (status, headers, bytes) = fixture.send(fixture.open(path, false)).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(headers[header::CONTENT_TYPE], content_type);
            assert_eq!(headers[header::CACHE_CONTROL], "public, max-age=31536000, immutable");
            assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert_eq!(path, format!("/catalog/assets/sha384-{}.{}", hex::encode(sha2::Sha384::digest(&bytes)), extension));
            assert!(!String::from_utf8(bytes).unwrap().contains(&fixture.cookie));
        }
        assert!(fixture.received().is_empty());

        let (status, headers, _) = fixture.send(fixture.open("/catalog", false)).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(headers[header::LOCATION], "/computer");
        assert_eq!(headers[header::SET_COOKIE], "__Host-computer-return=/catalog; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax");
        let fetch = axum::http::Request::get("/catalog").body(Body::empty()).unwrap();
        assert_eq!(fixture.send(fetch).await.0, StatusCode::UNAUTHORIZED);
        assert!(fixture.received().is_empty());
    })
    .await
    .expect("the test finished in time");
}
