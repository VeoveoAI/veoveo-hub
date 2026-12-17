//! A Computer browser session reads Audit through its admitted App and a native
//! upstream. The same linked tool called through ordinary MCP has no viewer authority.

#[path = "factory/gateway.rs"]
#[allow(
    dead_code,
    reason = "This integration test uses part of the fake gateway"
)]
mod gateway;
#[path = "support/hub.rs"]
mod hub;

use std::{net::Ipv4Addr, path::Path, sync::Arc, time::Duration};

use axum::{Json, Router, extract::State, http::HeaderMap, response::IntoResponse, routing::post};
use chrono::{TimeDelta, Utc};
use hub::{Hub, MCP_VERSION};
use openshell_sdk::SandboxSpec;
use reqwest::{Client, StatusCode, header};
use rmcp::model::{
    CallToolResult, DiscoverResult, Implementation, ListResourcesResult, ListToolsResult,
    ProtocolVersion, ServerCapabilities, Tool,
};
use secrecy::ExposeSecret as _;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use url::Url;
use veoveo_audit_contract::{
    AuditDailyQuery, AuditDraft, AuditOutcome, AuditPartition, AuditQuery, AuditRequest, platform,
};
use veoveo_fixtures::store::TestDb;
use veoveo_hub::{
    HubRefreshIssueRequest, HubState, IssuedHubRefreshToken,
    computers::ComputerProvisionSpec,
    contract::{AuthorizationServerId, PrincipalDisplayName},
};
use veoveo_hub_sdk::{
    DeploymentId, HubInternalTokenVerifier, OAuthClientId, Principal, ProtectedResourceId,
    apps::{UiVisibility, app_resource, link_tool_to_app},
    calls::{ACCESS_TOKEN_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE},
    registration::{
        AuthorizationDeclaration, ClientInformation, ClientMetadata, ClientRegistrationRequest,
        RegistrationDeclaration, ServerEndpoint, ServerVersion, assertion::CLIENT_ASSERTION_TYPE,
        statement::ServerKeyPair,
    },
};
use veoveo_store::{Instance, PlatformStore, StoreConfig};
use veoveo_types::{ResourceScheme, ServerSlug, Sha256Digest};

const APP: &str = "ui://fixture/audit";
const ENDPOINT: &str = "http://fixture.internal:8805/fixture/mcp";
const BROWSER: &str = "fixture-browser";
const PERSON: &str = "https://identity.example#viewer";
const COOKIE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const POLICY: &str = "version: 1\nnetwork_policies: {}\n";

#[tokio::test]
async fn the_audit_app_reads_only_its_admitted_partitions_with_signed_provenance() {
    tokio::time::timeout(Duration::from_secs(120), qualify())
        .await
        .expect("the audit viewer qualification exceeded two minutes");
}

async fn qualify() {
    let _ = veoveo_hub_sdk::tls::install();
    let directory = tempfile::tempdir().unwrap();
    let db = TestDb::new().await;

    let (gateway, native) = gateway::Gateway::start().await;
    gateway.ready_on_start();
    native
        .workspace("services")
        .create_sandbox(SandboxSpec {
            name: Some("viewer".into()),
            image: Some("fixture:latest".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let (gateway_url, pem) = gateway.serve_tls().await;
    let ca = directory.path().join("gateway.pem");
    std::fs::write(&ca, pem).unwrap();
    let policy = directory.path().join("computer.yaml");
    std::fs::write(&policy, POLICY).unwrap();
    let computers = computers(&gateway_url, &ca, &policy);
    let hub = Hub::start_with_public_scheme(
        directory.path(),
        &db,
        Duration::from_secs(60),
        &[
            (
                "VEOVEO_APPS_SANDBOX_ORIGIN",
                "https://sandbox.apps.example".into(),
            ),
            ("VEOVEO_APPS_LISTEN_ADDRESS", "127.0.0.1:0".into()),
            ("VEOVEO_AUDIT_VIEWER_APP", APP.into()),
            (
                "VEOVEO_TEST_GATEWAY_BEARER",
                "synthetic-native-credential".into(),
            ),
            ("VEOVEO_TEST_MODEL_KEY", "synthetic-model-credential".into()),
            (
                "VEOVEO_TEST_OIDC_SECRET",
                "synthetic-oidc-credential".into(),
            ),
        ],
        "https",
        |config| configure(config, &computers, &gateway_url, &ca),
    )
    .await;
    let http = Client::new();
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    gateway.forward_port(8805, listener.local_addr().unwrap());
    let _instance = serve_viewer(&hub, &http, listener).await;
    let issued = browser_session(&hub, &db, computers).await;
    let state = HubState::new(db.a.clone());
    let prior = AuditDraft::builder(
        AuditRequest::background(),
        veoveo_hub::audit::hub_audit()
            .detail(&platform::AuditView {
                partition: AuditPartition::Installation,
            })
            .unwrap(),
        AuditOutcome::Success,
    )
    .build()
    .unwrap();
    let prior_id = prior.id().to_string();
    state.audit_store().append(&[prior]).await.unwrap();

    let partitions = app_call(&hub, &http, json!({"action":"partitions"})).await;
    assert_eq!(partitions["app"], APP, "{partitions}");
    assert_eq!(partitions["auditScope"], false);
    assert_eq!(partitions["status"], 200, "{partitions}");
    assert_eq!(
        partitions["body"],
        json!([{"kind":"tenant","tenant":"local"}, {"kind":"installation"}])
    );

    let view = app_call(
        &hub,
        &http,
        json!({"action":"view","partition":{"kind":"installation"}}),
    )
    .await;
    assert_eq!(view["status"], 200, "{view}");
    assert_eq!(view["body"]["partition"]["kind"], "installation");
    let id = view["body"]["id"].as_str().unwrap();
    let page = app_call(&hub, &http, json!({"action":"records","view":id})).await;
    assert_eq!(page["status"], 200, "{page}");
    assert!(
        page["body"]["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|record| record["id"] == prior_id),
        "the view grants a page containing the stored installation record: {page}"
    );

    let foreign = app_call(
        &hub,
        &http,
        json!({"action":"view","partition":{"kind":"tenant","tenant":"foreign"}}),
    )
    .await;
    assert_eq!(foreign["app"], APP);
    assert_eq!(foreign["status"], 403, "{foreign}");

    let scope_only = app_call(&hub, &http, json!({"action":"summary","view":id})).await;
    assert_eq!(scope_only["app"], APP);
    assert_eq!(scope_only["status"], 403, "{scope_only}");

    let token = form(
        http.post(format!("{}/oauth/token", hub.base)),
        &[
            ("grant_type", "refresh_token"),
            ("client_id", BROWSER),
            ("refresh_token", issued.token.as_str()),
            ("resource", &hub.installation.resource),
        ],
    )
    .send()
    .await
    .unwrap();
    let status = token.status();
    let token: Value = token.json().await.unwrap();
    assert_eq!(status, StatusCode::OK, "refresh error: {}", token["error"]);
    let ordinary = tool_result(
        http.post(format!("{}/mcp/local", hub.base))
            .bearer_auth(token["access_token"].as_str().unwrap())
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", MCP_VERSION)
            .header("Mcp-Method", "tools/call")
            .header("Mcp-Name", "fixture__read_audit")
            .json(&call("fixture__read_audit", json!({"action":"partitions"})))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(ordinary["app"], Value::Null, "{ordinary}");
    assert_eq!(ordinary["auditScope"], false);
    assert_eq!(ordinary["status"], 403, "{ordinary}");
}

fn computers(gateway: &Url, ca: &Path, policy: &Path) -> Value {
    json!({
        "gateway": {"endpoint": gateway, "certificateAuthority": ca, "bearerEnvironment": "VEOVEO_TEST_GATEWAY_BEARER"},
        "template": {"workspace": "installation", "name": "computer"},
        "policyFile": policy, "command": ["/bin/false"],
        "oauthClient": BROWSER, "profile": "local", "port": 4096,
        "hubProvider": {"profile": "computer-hub", "credentialKey": "HUB_REFERENCE"},
        "modelProvider": {"profile": "computer-model", "credentialKey": "MODEL_KEY", "secret": "fixture_model"},
        "loreProvider": {"profile": "computer-lore", "credentialKey": "LORE_REFERENCE"}
    })
}

fn model_secret() -> Value {
    json!({
        "id": "fixture_model", "source": "env", "purpose": "provider_api_key",
        "locator": "VEOVEO_TEST_MODEL_KEY", "owner": {"kind": "hub"}, "metadata": {}
    })
}

fn configure(config: &mut Value, computers: &Value, gateway: &Url, ca: &Path) {
    let resource = config["profiles"][0]["protectedResource"]
        .as_str()
        .unwrap()
        .to_owned();
    let issuer = config["authorizationServers"][0]["issuer"]
        .as_str()
        .unwrap()
        .to_owned();
    let base = issuer.strip_suffix("/oauth").unwrap();
    config["authorizationServers"][0]["authorizationEndpoint"] =
        json!(format!("{issuer}/authorize"));
    // The profile must declare PKCE to admit refresh. This fixture starts after
    // sign-in, so it never contacts the configured identity provider.
    config["profiles"][0]["authModes"] =
        json!(["oauth_client_credentials", "oidc_authorization_code_pkce"]);
    config["identityProviders"][0]["issuer"] = json!("https://identity.example");
    config["identityProviders"][0]["authorizationEndpoint"] =
        json!("https://identity.example/authorize");
    config["identityProviders"][0]["tokenEndpoint"] = json!("https://identity.example/token");
    config["oidcClients"] = json!([{
        "id": "local", "identityProvider": "local", "authorizationServer": "local",
        "allowedResources": [resource], "clientId": "fixture-oidc-broker",
        "redirectUri": format!("{issuer}/callback"), "authMethod": "client_secret_post",
        "credentialSecret": "fixture_oidc", "scopes": ["openid"], "metadata": {}
    }]);
    config["oauthClients"].as_array_mut().unwrap().push(json!({
        "id": BROWSER, "displayName": "Audit fixture browser", "authorizationServer": "local",
        "invocationMode": "direct", "allowedResources": [resource], "allowedScopes": ["mcp"],
        "grantTypes": ["authorization_code_pkce", "refresh_token"], "authMethods": ["none"],
        "redirectUris": [format!("{base}/computer/callback")], "metadata": {}
    }));
    config["authorization"]["grants"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "role": "admin", "subject": {"principal": PERSON}
        }));
    config["secrets"].as_array_mut().unwrap().extend([
        model_secret(),
        json!({
            "id": "fixture_oidc", "source": "env", "purpose": "oauth_client_secret",
            "locator": "VEOVEO_TEST_OIDC_SECRET", "owner": {"kind": "hub"}, "metadata": {}
        }),
    ]);
    config["computers"] = computers.clone();
    config["nativeUpstreams"] = json!({
        "gateway": gateway, "certificateAuthority": ca, "bearerEnvironment": "VEOVEO_TEST_GATEWAY_BEARER",
        "bindings": [{"endpoint":ENDPOINT,"workspace":"services","sandbox":"viewer","port":8805}]
    });
}

async fn browser_session(hub: &Hub, db: &TestDb, computers: Value) -> IssuedHubRefreshToken {
    // Begin after the OAuth login and native custody handoff. Keep the real refresh family,
    // Computer session and bridge family bearer, over the same database as the Hub.
    let state = HubState::new(db.a.clone());
    let principal: Principal = serde_json::from_value(json!({
        "id": PERSON, "kind": "user", "issuer": "https://identity.example", "subject": "viewer",
        "tenant": "local", "roles": ["administrator"], "scopes": [hub.installation.scope]
    }))
    .unwrap();
    let family = state
        .issue_refresh_token(HubRefreshIssueRequest {
            authorization_server: &AuthorizationServerId::parse("local").unwrap(),
            protected_resource: &ProtectedResourceId::parse(&hub.installation.resource).unwrap(),
            oauth_client_id: &OAuthClientId::parse(BROWSER).unwrap(),
            principal: &principal,
            principal_display_name: &PrincipalDisplayName::new("Audit fixture viewer").unwrap(),
            scopes: &principal.scopes,
            now: Utc::now(),
        })
        .await
        .unwrap();
    let provisioning: ComputerProvisionSpec = serde_json::from_value(json!({
        "config": computers, "modelSecret": model_secret(), "hubUrl": hub.installation.resource,
        "backend": "kubernetes", "policy": [], "template": []
    }))
    .unwrap();
    let store = state.hub_store();
    let computer = store
        .ensure_computer(
            principal.tenant.as_ref().unwrap(),
            &principal.id,
            &provisioning,
        )
        .await
        .unwrap();
    let handoff = store
        .begin_computer_handoff(&computer, &digest("synthetic-lore-client"))
        .await
        .unwrap();
    store
        .lock_computer_handoff(&computer, handoff)
        .await
        .unwrap()
        .unwrap()
        .complete(&family.grant.family_id, &digest(COOKIE))
        .await
        .unwrap();
    family
}

fn digest(value: &str) -> Sha256Digest {
    Sha256Digest::from_bytes(Sha256::digest(value.as_bytes()).into())
}

struct Viewer {
    http: Client,
    hub: String,
    resource: String,
    token_endpoint: Url,
    client_id: OAuthClientId,
    key: ServerKeyPair,
    verifier: HubInternalTokenVerifier,
}

async fn serve_viewer(hub: &Hub, http: &Client, listener: tokio::net::TcpListener) -> Instance {
    let key = ServerKeyPair::generate().unwrap();
    let slug = ServerSlug::parse("fixture").unwrap();
    let declaration: AuthorizationDeclaration = serde_json::from_value(json!({
        "permissions": [{"permission":"fixture.audit.read","resource":"fixture.audit","access":"read","risks":["sensitive","administer"]}],
        "requirements": {
            "resources": { APP: {"kind":"permission","permission":"fixture.audit.read"} },
            "tools": {"read_audit":{"kind":"permission","permission":"fixture.audit.read"}}
        },
        "callsHub": true
    })).unwrap();
    let metadata = ClientMetadata::new(
        key.public_key().clone(),
        RegistrationDeclaration {
            slug: slug.clone(),
            deployment: DeploymentId::new(),
            uri_scheme: ResourceScheme::parse("fixture").unwrap(),
            version: ServerVersion::new("0.1.0").unwrap(),
            endpoint: ServerEndpoint::new(Url::parse(ENDPOINT).unwrap()).unwrap(),
            surfaces: None,
        },
        declaration,
    )
    .unwrap();
    let endpoint = Url::parse(&hub.installation.token_endpoint)
        .unwrap()
        .join("register")
        .unwrap();
    let software_statement = key
        .sign_statement(&metadata, &endpoint, Utc::now())
        .unwrap();
    let registered = http
        .post(format!("{}/oauth/register", hub.base))
        .bearer_auth(hub.secret("VEOVEO_REGISTRATION_SECRET"))
        .json(&ClientRegistrationRequest {
            metadata,
            software_statement,
        })
        .send()
        .await
        .unwrap();
    let status = registered.status();
    if status != StatusCode::CREATED {
        let error: Value = registered.json().await.unwrap();
        panic!(
            "viewer registration failed with {status}: {}",
            error["error_description"]
        );
    }
    let registration: ClientInformation = registered.json().await.unwrap();
    let grant = registration.database.as_ref().unwrap();
    let store = PlatformStore::connect(
        StoreConfig::builder(grant.url.as_str(), grant.password.clone())
            .username(grant.username.as_str())
            .max_connections(4)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let instance = Instance::start(&store, &slug).await.unwrap();
    let viewer = Viewer {
        http: http.clone(),
        hub: hub.base.clone(),
        resource: hub.installation.resource.clone(),
        token_endpoint: Url::parse(&hub.installation.token_endpoint).unwrap(),
        client_id: registration.client_id,
        key,
        verifier: HubInternalTokenVerifier::from_access_tokens(&registration.access_tokens, slug)
            .unwrap(),
    };
    let router = Router::new()
        .route("/fixture/mcp", post(viewer_mcp))
        .with_state(Arc::new(viewer));
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    instance
}

async fn viewer_mcp(
    State(viewer): State<Arc<Viewer>>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> impl IntoResponse {
    let id = &request["id"];
    if id.is_null() {
        return StatusCode::ACCEPTED.into_response();
    }
    let result = match request["method"].as_str().unwrap() {
        "server/discover" => json!(
            DiscoverResult::new(
                vec![ProtocolVersion::V_2026_07_28],
                ServerCapabilities::builder()
                    .enable_resources()
                    .enable_tools()
                    .build(),
            )
            .with_server_info(Implementation::new("audit-fixture", "0.1.0"))
        ),
        "initialize" => json!({
            "protocolVersion": MCP_VERSION,
            "capabilities": {"resources":{},"tools":{}},
            "serverInfo": {"name":"Audit fixture","version":"0.1.0"}
        }),
        "ping" => json!({}),
        "resources/list" => json!(ListResourcesResult::with_all_items(vec![app_resource(
            APP,
            "Audit fixture"
        )])),
        "tools/list" => json!(ListToolsResult::with_all_items(vec![link_tool_to_app(
            Tool::new(
                "read_audit",
                "Read Audit through the Hub",
                Arc::new(serde_json::Map::from_iter([(
                    "type".into(),
                    json!("object")
                )])),
            ),
            APP,
            &[UiVisibility::App, UiVisibility::Model],
        )])),
        "tools/call" => {
            let token = headers[header::AUTHORIZATION]
                .to_str()
                .unwrap()
                .strip_prefix("Bearer ")
                .unwrap();
            let read = viewer.read(token, &request["params"]["arguments"]).await;
            json!(CallToolResult::structured(read))
        }
        method => panic!("unexpected viewer MCP method {method}"),
    };
    Json(json!({"jsonrpc":"2.0","id":id,"result":result})).into_response()
}

impl Viewer {
    async fn read(&self, subject: &str, arguments: &Value) -> Value {
        let identity = self.verifier.verify(subject).unwrap();
        let context = identity.request_context.unwrap();
        let assertion = self
            .key
            .client_assertion(&self.client_id, &self.token_endpoint, Utc::now())
            .unwrap();
        let exchange = form(
            self.http.post(format!("{}/oauth/token", self.hub)),
            &[
                ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                ("client_id", self.client_id.as_str()),
                ("client_assertion_type", CLIENT_ASSERTION_TYPE),
                ("client_assertion", assertion.expose_secret()),
                ("subject_token", subject),
                ("subject_token_type", ACCESS_TOKEN_TOKEN_TYPE),
                ("resource", &self.resource),
                (
                    "authorization_details",
                    r#"[{"type":"https://veoveo.ai/oauth/permissions","actions":[]}]"#,
                ),
            ],
        )
        .send()
        .await
        .unwrap();
        let status = exchange.status();
        let exchanged: Value = exchange.json().await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "exchange error: {}",
            exchanged["error"]
        );
        let token = exchanged["access_token"].as_str().unwrap();
        let base = format!("{}/admin/local/console/audit", self.hub);
        let action = arguments["action"].as_str().unwrap();
        let request = match action {
            "partitions" => self.http.get(format!("{base}/partitions")),
            "view" => self
                .http
                .post(format!("{base}/views"))
                .json(&arguments["partition"]),
            "records" | "summary" => {
                let query = if action == "records" {
                    serde_json::to_string(&AuditQuery::new(AuditPartition::Installation)).unwrap()
                } else {
                    let today = Utc::now()
                        .date_naive()
                        .and_time(chrono::NaiveTime::MIN)
                        .and_utc();
                    serde_json::to_string(&AuditDailyQuery {
                        partition: AuditPartition::Installation,
                        from: today,
                        until: today + TimeDelta::days(1),
                        cursor: None,
                        limit: 50,
                    })
                    .unwrap()
                };
                let mut url = Url::parse(&format!("{base}/{action}")).unwrap();
                url.query_pairs_mut()
                    .append_pair("query", &query)
                    .append_pair("view", arguments["view"].as_str().unwrap());
                self.http.get(url)
            }
            _ => panic!("unknown fixture operation"),
        };
        let response = request.bearer_auth(token).send().await.unwrap();
        let status = response.status();
        let body: Value = if status == StatusCode::OK {
            response.json().await.unwrap()
        } else {
            json!(response.text().await.unwrap())
        };
        json!({
            "status":status.as_u16(), "body":body, "app":context.app,
            "auditScope":identity.actor.scopes.iter().any(|scope| scope.as_str() == "audit:read")
        })
    }
}

fn form(request: reqwest::RequestBuilder, values: &[(&str, &str)]) -> reqwest::RequestBuilder {
    let mut body = url::form_urlencoded::Serializer::new(String::new());
    body.extend_pairs(values.iter().copied());
    request
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body.finish())
}

fn call(name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":name,"arguments":arguments,"_meta":{
            "io.modelcontextprotocol/protocolVersion":MCP_VERSION,
            "io.modelcontextprotocol/clientInfo":{"name":"Audit fixture","version":"0.1.0"},
            "io.modelcontextprotocol/clientCapabilities":{}
        }}
    })
}

async fn app_call(hub: &Hub, http: &Client, arguments: Value) -> Value {
    let origin = hub
        .installation
        .token_endpoint
        .strip_suffix("/oauth/token")
        .unwrap();
    tool_result(
        http.post(format!("{}/apps/fixture/audit", hub.base))
            .header(header::ORIGIN, origin)
            .header(header::COOKIE, format!("__Host-computer={COOKIE}"))
            .json(&call("read_audit", arguments))
            .send()
            .await
            .unwrap(),
    )
    .await
}

async fn tool_result(response: reqwest::Response) -> Value {
    let status = response.status();
    let body = response.text().await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    let message: Value = serde_json::from_str(&body).unwrap();
    let result = &message["result"]["structuredContent"];
    assert!(
        result.is_object(),
        "expected a structured tool result: {message}"
    );
    result.clone()
}
