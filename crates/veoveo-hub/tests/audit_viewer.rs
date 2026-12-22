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

use std::{
    net::Ipv4Addr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::State,
    http::HeaderMap,
    response::IntoResponse,
    routing::{get, post},
};
use chrono::{TimeDelta, Utc};
use hub::{Hub, MCP_VERSION};
use openshell_sdk::{OpenShellClient, SandboxSpec, raw::proto as p};
use prost::Message;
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
    control_plane::OAuthRefreshToken,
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
const ACTORS: &str = "ui://fixture/actors";
const TASKS: &str = "ui://fixture/tasks";
const USAGE: &str = "ui://fixture/usage";
const OVERVIEW: &str = "ui://fixture/overview";
const MEMBER: &str = "https://identity.example#member";
const SENSITIVE_ONLY: &str = "https://identity.example#sensitive-only";
const SENSITIVE_ONLY_COOKIE: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcded";
const MEMBER_COOKIE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee";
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
            ("VEOVEO_ACTORS_VIEWER_APP", ACTORS.into()),
            ("VEOVEO_TASKS_VIEWER_APP", TASKS.into()),
            ("VEOVEO_USAGE_VIEWER_APP", USAGE.into()),
            ("VEOVEO_OVERVIEW_VIEWER_APP", OVERVIEW.into()),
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
    let issued = browser_session(&hub, &db, &computers, "viewer", &["administrator"], COOKIE).await;
    browser_session(&hub, &db, &computers, "member", &[], MEMBER_COOKIE).await;
    browser_session(
        &hub,
        &db,
        &computers,
        "sensitive-only",
        &["administrator"],
        SENSITIVE_ONLY_COOKIE,
    )
    .await;
    let state = HubState::new(db.a.clone());
    // This synthetic owner has an IdP-issued retained principal and a
    // Hub-issued browser access token. Serve the exact native read on the
    // owner's ready sandbox, with a separate actor's sandbox absent.
    let native_reads = seed_native_sessions(&state, &gateway, &native).await;
    let sessions = operational_call(
        &hub,
        &http,
        COOKIE,
        "actors",
        json!({"action":"actors","view":"sessions"}),
    )
    .await;
    assert_eq!(sessions["status"], 200, "{sessions}");
    let rows = sessions["body"]["sessions"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["parent"], rows[0]["session"]);
    assert_eq!(rows[0]["agent"], "build");
    assert_eq!(rows[0]["model"]["provider"], "fixture-provider");
    let projected = sessions["body"].to_string();
    assert!(!projected.contains("ses_fixture_parent"));
    assert!(!projected.contains("fixture private title"));
    assert_eq!(native_reads.load(Ordering::SeqCst), 1);
    let another = operational_call(
        &hub,
        &http,
        MEMBER_COOKIE,
        "actors",
        json!({"action":"actors","view":"sessions"}),
    )
    .await;
    assert_eq!(another["status"], 404, "{another}");
    assert_eq!(native_reads.load(Ordering::SeqCst), 1);
    let wrong_owner = operational_call(
        &hub,
        &http,
        MEMBER_COOKIE,
        "actors",
        json!({"action":"actors","view":"sessions","principal":PERSON}),
    )
    .await;
    assert_eq!(wrong_owner["status"], 403, "{wrong_owner}");
    assert_eq!(native_reads.load(Ordering::SeqCst), 1);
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

    // Both people are visible to the tenant administrator, while a foreign
    // tenant's known person and another actor's metadata stay out of own reads.
    for (tenant, principal, name) in [
        ("local", PERSON, "Owner fixture"),
        ("local", MEMBER, "Member fixture"),
        (
            "foreign",
            "https://identity.example#foreign",
            "Foreign fixture",
        ),
    ] {
        state
            .hub_store()
            .record_person(
                &veoveo_hub::person::Person {
                    tenant: tenant.parse().unwrap(),
                    principal: principal.parse().unwrap(),
                    name: PrincipalDisplayName::new(name).unwrap(),
                    email: None,
                },
                Utc::now(),
            )
            .await
            .unwrap();
    }
    let own = operational_call(
        &hub,
        &http,
        MEMBER_COOKIE,
        "actors",
        json!({"action":"actors"}),
    )
    .await;
    assert_eq!(own["app"], ACTORS);
    assert_eq!(own["status"], 200, "{own}");
    assert_eq!(own["body"]["rows"].as_array().unwrap().len(), 1);
    assert_eq!(own["body"]["rows"][0]["principal"], MEMBER);
    let access = &own["body"]["rows"][0]["access"];
    assert_eq!(access["own"], true);
    assert_eq!(
        access["roles"],
        json!([{"name":"fixture-personal-reader","source":{"kind":"direct"}}])
    );
    let permissions = access["permissions"].as_array().unwrap();
    let permission = |name: &str| permissions.iter().find(|p| p["name"] == name).unwrap();
    assert_eq!(
        permission("fixture.actors.read")["grantedBy"],
        json!(["fixture-personal-reader"])
    );
    assert_eq!(permission("fixture.audit.read")["grantedBy"], json!([]));
    assert_eq!(access["truncated"], false);
    let foreign_own = operational_call(
        &hub,
        &http,
        MEMBER_COOKIE,
        "actors",
        json!({"action":"actors", "principal":PERSON}),
    )
    .await;
    assert_eq!(foreign_own["status"], 403);
    let member_tenant = operational_call(
        &hub,
        &http,
        MEMBER_COOKIE,
        "actors",
        json!({"action":"actors", "scope":"tenant"}),
    )
    .await;
    assert_eq!(member_tenant["status"], 403);
    let sensitive_only = operational_call(
        &hub,
        &http,
        SENSITIVE_ONLY_COOKIE,
        "actors",
        json!({"action":"actors","scope":"tenant"}),
    )
    .await;
    assert_eq!(sensitive_only["status"], 403, "{sensitive_only}");
    let tenant = operational_call(
        &hub,
        &http,
        COOKIE,
        "actors",
        json!({"action":"actors","scope":"tenant"}),
    )
    .await;
    assert_eq!(tenant["status"], 200, "{tenant}");
    let actors = tenant["body"]["rows"].as_array().unwrap();
    assert!(actors.iter().any(|actor| actor["principal"] == PERSON));
    assert!(actors.iter().any(|actor| actor["principal"] == MEMBER));
    assert!(
        !actors
            .iter()
            .any(|actor| actor["principal"] == "https://identity.example#foreign")
    );
    assert!(actors.iter().all(|actor| actor.get("email").is_none()));
    assert!(
        actors
            .iter()
            .all(|actor| actor["access"]["permissions"].is_null())
    );
    let selected = operational_call(
        &hub,
        &http,
        COOKIE,
        "actors",
        json!({"action":"actors","scope":"tenant","principal":MEMBER}),
    )
    .await;
    let other = &selected["body"]["rows"][0]["access"];
    assert_eq!(other["own"], false);
    assert_eq!(other["roles"], access["roles"]);
    assert_eq!(other["permissions"], access["permissions"]);
    for (page, app) in [("tasks", TASKS), ("usage", USAGE), ("overview", OVERVIEW)] {
        let read = operational_call(&hub, &http, MEMBER_COOKIE, page, json!({"action":page})).await;
        assert_eq!(read["app"], app);
        assert_eq!(read["status"], 200, "{read}");
        let wrong =
            operational_call(&hub, &http, MEMBER_COOKIE, "actors", json!({"action":page})).await;
        assert_eq!(wrong["app"], ACTORS);
        assert_eq!(wrong["status"], 403, "{wrong}");
        let tenant = operational_call(
            &hub,
            &http,
            COOKIE,
            page,
            json!({"action":page,"scope":"tenant"}),
        )
        .await;
        assert_eq!(tenant["status"], 200, "{tenant}");
    }
    let tenant_sessions = operational_call(
        &hub,
        &http,
        COOKIE,
        "actors",
        json!({"action":"actors","scope":"tenant","view":"sessions"}),
    )
    .await;
    assert_eq!(tenant_sessions["status"], 403, "{tenant_sessions}");
    let tenant_session_filter = operational_call(
        &hub,
        &http,
        COOKIE,
        "tasks",
        json!({"action":"tasks","scope":"tenant","session":format!("sha256:{}","a".repeat(64))}),
    )
    .await;
    assert_eq!(
        tenant_session_filter["status"], 403,
        "{tenant_session_filter}"
    );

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
    // The native request remains owner/session bound after a family rotation
    // or revocation. Revoking the current synthetic family closes entry.
    let refreshed = OAuthRefreshToken::parse(token["refresh_token"].as_str().unwrap()).unwrap();
    assert!(
        state
            .revoke_refresh_token_family(
                &refreshed,
                &AuthorizationServerId::parse("local").unwrap(),
                &ProtectedResourceId::parse(&hub.installation.resource).unwrap(),
                &OAuthClientId::parse(BROWSER).unwrap(),
                Utc::now()
            )
            .await
            .unwrap()
            .is_some()
    );
    let revoked = http
        .post(format!("{}/apps/fixture/actors", hub.base))
        .header(
            header::ORIGIN,
            hub.installation
                .token_endpoint
                .strip_suffix("/oauth/token")
                .unwrap(),
        )
        .header(header::COOKIE, format!("__Host-computer={COOKIE}"))
        .json(&call(
            "read_actors",
            json!({"action":"actors","view":"sessions"}),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(native_reads.load(Ordering::SeqCst), 1);
}

fn fixture_policy() -> p::sandbox::v1::SandboxPolicy {
    openshell_policy::validate_and_canonicalize_sandbox_policy(
        openshell_policy::parse_sandbox_policy(POLICY).unwrap(),
    )
    .unwrap()
}

/// Put one matching already-ready sandbox in the fake native gateway. This
/// fixture uses the actual HTTP route and native forwarding, without launching a
/// real Computer, changing any identity grants or starting native programs.
async fn seed_native_sessions(
    state: &HubState,
    gateway: &gateway::Gateway,
    native: &OpenShellClient,
) -> Arc<AtomicUsize> {
    let computer = state
        .hub_store()
        .owned_computer(&"local".parse().unwrap(), &PERSON.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    let name = computer.native_name();
    let providers = [
        veoveo_hub::computers::HUB_PROVIDER,
        veoveo_hub::computers::MODEL_PROVIDER,
        veoveo_hub::computers::LORE_PROVIDER,
    ]
    .map(str::to_owned);
    for provider in &providers {
        gateway.add_provider(&name, provider);
    }
    gateway.set_template(
        &name,
        p::SandboxWorkloadTemplate {
            metadata: Some(p::ObjectMeta {
                name: name.clone(),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    let reads = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    gateway.forward_port(4096, listener.local_addr().unwrap());
    let router=Router::new().route("/api/session",get(|State(reads):State<Arc<AtomicUsize>>,uri:axum::http::Uri,headers:HeaderMap|async move {
        assert_eq!(uri.query(),Some("limit=50&order=desc"));
        assert_eq!(headers[header::HOST],"127.0.0.1");
        assert!(!headers.contains_key(header::AUTHORIZATION));
        assert!(!headers.contains_key(header::COOKIE));
        reads.fetch_add(1,Ordering::SeqCst);
        Json(json!({"data":[{
            "id":"ses_fixture_parent","title":"fixture private title","agent":"build","model":{"providerID":"fixture-provider","id":"fixture/model"},"time":{"created":1760000000000_i64,"updated":1760000000000_i64}
        },{"id":"ses_fixture_child","parentID":"ses_fixture_parent","time":{"created":1760000000000_i64,"updated":1760000001000_i64,"idle":1760000001000_i64},"outcome":"succeeded"}],"cursor":{}}))
    })).with_state(reads.clone());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    native
        .raw_grpc_fresh()
        .await
        .unwrap()
        .create_sandbox(p::CreateSandboxRequest {
            workspace_scope: Some(p::workspace_selector(name.clone())),
            name: name.clone(),
            workload_template: name,
            annotations: std::collections::HashMap::from([(
                "openshell.nvidia.com/retention".into(),
                "persistent".into(),
            )]),
            spec: Some(p::SandboxSpec {
                command: vec!["/bin/false".into()],
                policy: Some(fixture_policy()),
                providers: providers.into(),
                restart_policy: p::SandboxRestartPolicy::Always as i32,
                environment: std::collections::HashMap::from([(
                    "PUBLIC_BASE_PATH".into(),
                    computer.base_path(),
                )]),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    reads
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
    let operational_permissions = json!([
        "fixture.actors.read",
        "fixture.tasks.read",
        "fixture.usage.read",
        "fixture.overview.read"
    ]);
    config["authorization"]["roles"].as_array_mut().unwrap().extend([
        json!({"name":"fixture-personal-reader","access":["read"],"risks":[],"permissions":operational_permissions}),
        json!({"name":"fixture-operational-reader","access":["read"],"risks":["sensitive"],"permissions":operational_permissions}),
        json!({"name":"fixture-tenant-reader","access":["read"],"risks":["sensitive","administer"],"permissions":operational_permissions}),
        json!({"name":"fixture-audit-reader","access":["read"],"risks":["sensitive","administer"],"permissions":["fixture.audit.read"]}),
    ]);
    for (principal, role) in [
        (PERSON, "fixture-tenant-reader"),
        (PERSON, "fixture-audit-reader"),
        (MEMBER, "fixture-personal-reader"),
        (SENSITIVE_ONLY, "fixture-operational-reader"),
    ] {
        config["authorization"]["grants"]
            .as_array_mut()
            .unwrap()
            .push(json!({"role":role,"subject":{"principal":principal}}));
    }
    // The only kernel admin_read rule remains the support fixture's separate
    // local administrator; no Computer browser principal receives that action.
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

async fn browser_session(
    hub: &Hub,
    db: &TestDb,
    computers: &Value,
    subject: &str,
    roles: &[&str],
    cookie: &str,
) -> IssuedHubRefreshToken {
    // Begin after the OAuth login and native custody handoff. Keep the real refresh family,
    // Computer session and bridge family bearer, over the same database as the Hub.
    let state = HubState::new(db.a.clone());
    let principal: Principal = serde_json::from_value(json!({
        "id": format!("https://identity.example#{subject}"), "kind": "user", "issuer": "https://identity.example", "subject": subject,
        "tenant": "local", "roles": roles, "scopes": [hub.installation.scope]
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
        "backend": "kubernetes", "policy": fixture_policy().encode_to_vec(), "template": []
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
        .begin_computer_handoff(
            &computer,
            &digest(&format!("synthetic-lore-client-{subject}")),
        )
        .await
        .unwrap();
    store
        .lock_computer_handoff(&computer, handoff)
        .await
        .unwrap()
        .unwrap()
        .complete(&family.grant.family_id, &digest(cookie))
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
        "permissions": [
            {"permission":"fixture.audit.read","resource":"fixture.audit","access":"read","risks":["sensitive","administer"]},
            {"permission":"fixture.actors.read","resource":"fixture.actors","access":"read","risks":[]},
            {"permission":"fixture.tasks.read","resource":"fixture.tasks","access":"read","risks":[]},
            {"permission":"fixture.usage.read","resource":"fixture.usage","access":"read","risks":[]},
            {"permission":"fixture.overview.read","resource":"fixture.overview","access":"read","risks":[]}
        ],
        "requirements": {
            "resources": { APP: {"kind":"permission","permission":"fixture.audit.read"},
                ACTORS:{"kind":"permission","permission":"fixture.actors.read"}, TASKS:{"kind":"permission","permission":"fixture.tasks.read"},
                USAGE:{"kind":"permission","permission":"fixture.usage.read"}, OVERVIEW:{"kind":"permission","permission":"fixture.overview.read"}},
            "tools": {"read_audit":{"kind":"permission","permission":"fixture.audit.read"},
                "read_actors":{"kind":"permission","permission":"fixture.actors.read"},
                "read_tasks":{"kind":"permission","permission":"fixture.tasks.read"},
                "read_usage":{"kind":"permission","permission":"fixture.usage.read"},
                "read_overview":{"kind":"permission","permission":"fixture.overview.read"}}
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
        "resources/list" => json!(ListResourcesResult::with_all_items(
            [APP, ACTORS, TASKS, USAGE, OVERVIEW]
                .into_iter()
                .map(|uri| app_resource(uri, "Viewer fixture"))
                .collect::<Vec<_>>()
        )),
        "tools/list" => json!(ListToolsResult::with_all_items(
            [
                (APP, "read_audit"),
                (ACTORS, "read_actors"),
                (TASKS, "read_tasks"),
                (USAGE, "read_usage"),
                (OVERVIEW, "read_overview")
            ]
            .into_iter()
            .map(|(uri, tool)| link_tool_to_app(
                Tool::new(
                    tool,
                    "Read the fixture viewer through Hub",
                    Arc::new(serde_json::Map::from_iter([(
                        "type".into(),
                        json!("object")
                    )]))
                ),
                uri,
                &[UiVisibility::App, UiVisibility::Model]
            ))
            .collect::<Vec<_>>()
        )),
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
            "actors" | "tasks" | "usage" | "overview" => {
                let mut url =
                    Url::parse(&format!("{}/admin/local/console/{action}", self.hub)).unwrap();
                for key in ["scope", "principal", "view", "session"] {
                    if let Some(value) = arguments[key].as_str() {
                        url.query_pairs_mut().append_pair(key, value);
                    }
                }
                self.http.get(url)
            }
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

async fn operational_call(
    hub: &Hub,
    http: &Client,
    cookie: &str,
    page: &str,
    arguments: Value,
) -> Value {
    let origin = hub
        .installation
        .token_endpoint
        .strip_suffix("/oauth/token")
        .unwrap();
    tool_result(
        http.post(format!("{}/apps/fixture/{page}", hub.base))
            .header(header::ORIGIN, origin)
            .header(header::COOKIE, format!("__Host-computer={cookie}"))
            .json(&call(&format!("read_{page}"), arguments))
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
