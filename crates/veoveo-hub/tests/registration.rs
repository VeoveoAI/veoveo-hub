//! Runs the Hub binary against a disposable PostgreSQL database, registers the SDK's
//! Observatory fixture server through the RFC 7591 flow with the SDK's registration client,
//! and checks the role decisions, the skills a caller is offered, the namespace pin, the
//! database grant, that a live registration costs no writes while idle, and the end of a
//! registration from the server's and a caller's side.

#[path = "support/hub.rs"]
mod hub;
#[path = "support/servers.rs"]
mod servers;

use std::{
    collections::BTreeSet,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Router,
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::{DateTime, Utc};
use hub::Hub;
use rmcp::{
    ClientLifecycleMode, ClientServiceExt,
    model::{
        GetSkillRequestParams, ProtocolVersion, ReadResourceRequestParams, ResourceContents,
        SkillResources,
    },
    service::{RoleClient, RunningService},
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
        streamable_http_server::StreamableHttpService,
    },
};
use secrecy::SecretString;
use veoveo_fixtures::store::TestDb;
use veoveo_hub::{local::LocalCaller, registration::HOUSEKEEPING_INTERVAL};
use veoveo_hub_sdk::registration::{
    AccessTokenTrust, AuthorizationDeclaration, ClientMetadata, DatabaseGrant, MlDsa87Jwk,
    MlDsa87JwkSet, RegistrationDeclaration, RegistrationErrorCode, ServerEndpoint, ServerVersion,
    client::{ClientError, RegistrationClient},
    statement::ServerKeyPair,
};
use veoveo_hub_sdk::{HubInternalIdentity, HubInternalTokenVerifier};
use veoveo_hub_sdk_fixture::mcp::hosted as observatory;
use veoveo_store::{Instance, PlatformStore, StoreConfig};
use veoveo_types::{ResourceScheme, ServerSlug};

const READING: &str = "observatory://reading/sensor-a";
const CONTRACT: &str = "observatory://contract";
const DOCUMENTS: &str = "observatory://docs";
const SKILL: &str = "skill://observatory/read-readings/SKILL.md";
const SKILL_REFERENCE: &str = "skill://observatory/read-readings/references/units.md";
/// The grace period the Hub gives a registration without a live process.
const GRACE_SECONDS: u64 = 5;

#[tokio::test]
async fn registered_servers_route_by_role_receive_a_login_and_end_with_their_process() {
    tokio::time::timeout(Duration::from_secs(180), qualify())
        .await
        .expect("registration qualification exceeded three minutes");
}

async fn qualify() {
    let _ = veoveo_hub_sdk::tls::install();
    let directory = tempfile::tempdir().unwrap();
    let db = TestDb::new().await;
    // A rotation's next key: published for verification, never used to sign.
    let next_key = ServerKeyPair::generate().unwrap();
    let hub = Hub::start_with(
        directory.path(),
        &db,
        Duration::from_secs(GRACE_SECONDS),
        &[(
            "VEOVEO_FORWARDED_TOKEN_VERIFICATION_KEY_B64",
            BASE64_STANDARD.encode(next_key.pkcs8_der()),
        )],
        |_| {},
    )
    .await;
    let signing_key_id = MlDsa87Jwk::new(
        ServerKeyPair::from_pkcs8_der(
            &BASE64_STANDARD
                .decode(hub.secret("VEOVEO_FORWARDED_TOKEN_KEY_B64"))
                .unwrap(),
        )
        .unwrap()
        .public_key()
        .clone(),
    )
    .kid();
    let registration_secret = hub.secret("VEOVEO_REGISTRATION_SECRET");
    let http = reqwest::Client::new();
    let slug = ServerSlug::parse("observatory").unwrap();

    // The fixture server listens before it registers, so its endpoint is known.
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let server_endpoint = format!("http://{}/observatory/mcp", listener.local_addr().unwrap());
    let issuer = url::Url::parse(&hub.base).unwrap();
    let registration_endpoint = RegistrationClient::discover(&http, &issuer).await.unwrap();
    let key = ServerKeyPair::generate().unwrap();
    let replica_key = ServerKeyPair::from_pkcs8_der(key.pkcs8_der()).unwrap();
    let client = registration_client(
        &http,
        &registration_endpoint,
        registration_secret,
        &server_endpoint,
        key,
    );
    let registration = client.register().await.unwrap();
    assert_eq!(registration.access_tokens().issuer.as_str(), hub.base);

    // The grant is a login in the server's group role: it migrates the server's own
    // schema as that role and holds the kernel instance that keeps it registered.
    let grant = registration
        .database()
        .expect("every registration receives a login")
        .clone();
    assert!(grant.username.as_str().starts_with("observatory_"));
    let server = connect(&grant).await;
    // Loaded at runtime: `sqlx::migrate!` would apply this crate's `sqlx.toml`, which
    // names the Hub's own history table, to a server's migrations.
    let migrator = sqlx::migrate::Migrator::new(std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/registration/migrations"
    )))
    .await
    .unwrap();
    server.migrate_server(&slug, migrator).await.unwrap();
    let access = sqlx::query_file!(
        "tests/registration/table_access.sql",
        grant.username.as_str(),
        "observatory",
        "reading",
    )
    .fetch_one(db.a.pool())
    .await
    .unwrap();
    assert_eq!(access.owner, "server_observatory");
    assert!(access.insert, "the login writes its server's tables");
    assert_eq!(server.current_servers().await.unwrap(), ["observatory"]);
    let instance = Instance::start(&server, &slug).await.unwrap();

    // The issuer's RFC 8414 `jwks_uri` publishes the keys the registration response
    // names, so the fixture verifies every forwarded token with the published set.
    let published = published_keys(&http, &hub).await;
    assert_eq!(published, registration.access_tokens().jwks);
    assert_eq!(
        serde_json::to_value(&published).unwrap()["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| key["kid"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>(),
        [
            signing_key_id.as_str().to_owned(),
            MlDsa87Jwk::new(next_key.public_key().clone())
                .kid()
                .as_str()
                .to_owned()
        ],
        "the set publishes the signing key, then the verification key"
    );
    let fixture = Fixture::default();
    *fixture.verifier.lock().unwrap() = Some(
        HubInternalTokenVerifier::from_access_tokens(
            &AccessTokenTrust {
                jwks: published,
                ..registration.access_tokens().clone()
            },
            slug.clone(),
        )
        .unwrap(),
    );
    let served = fixture.clone();
    tokio::spawn(async move {
        let service = StreamableHttpService::new(
            || Ok(observatory()),
            veoveo_hub_sdk::stateless_session_manager(),
            veoveo_hub_sdk::canonical_streamable_http_server_config(),
        );
        let router = Router::new()
            .nest_service("/observatory/mcp", service)
            .layer(axum::middleware::from_fn_with_state(served, authenticate));
        axum::serve(listener, router).await.unwrap();
    });

    // A second key cannot claim the pinned namespace.
    let impostor = registration_client(
        &http,
        &registration_endpoint,
        registration_secret,
        &server_endpoint,
        ServerKeyPair::generate().unwrap(),
    );
    match impostor.register().await {
        Err(ClientError::Rejected {
            status: reqwest::StatusCode::BAD_REQUEST,
            error: Some(error),
        }) => assert_eq!(
            error.error,
            RegistrationErrorCode::UnapprovedSoftwareStatement
        ),
        other => panic!("expected a pinned-namespace rejection, got {other:?}"),
    }
    // No server may take the Hub's own schema, or the name of the Apps sandbox proxy's
    // origin, as its slug.
    for slug in ["hub", "sandbox"] {
        let reserved = reserved_slug_client(
            &http,
            &registration_endpoint,
            registration_secret,
            &server_endpoint,
            slug,
        );
        match reserved.register().await {
            Err(ClientError::Rejected {
                status: reqwest::StatusCode::BAD_REQUEST,
                error: Some(error),
            }) => assert_eq!(error.error, RegistrationErrorCode::InvalidClientMetadata),
            other => panic!("expected the slug {slug} to be refused, got {other:?}"),
        }
    }
    // A public route's base names this instance under the issuer's origin; an app origin
    // needs the installation's Apps, which this Hub does not host.
    let hooks = surfaces_client(
        &http,
        &registration_endpoint,
        registration_secret,
        &server_endpoint,
        serde_json::json!({"publicRoutes": [
            {"prefix": "/beacon/hooks/", "maxBodyBytes": 1024, "requestsPerMinute": 60}
        ]}),
    );
    let deployment = hooks.metadata().registration.deployment;
    let registered = hooks.register().await.unwrap();
    assert_eq!(
        registered.public_base().map(|base| base.as_str()),
        Some(format!("{}/instances/{deployment}/beacon", hub.base).as_str())
    );
    assert!(registered.app_origin().is_none());
    hooks.deregister(registered).await.unwrap();
    let origin = surfaces_client(
        &http,
        &registration_endpoint,
        registration_secret,
        &server_endpoint,
        serde_json::json!({"appOrigin": true}),
    );
    match origin.register().await {
        Err(ClientError::Rejected {
            status: reqwest::StatusCode::BAD_REQUEST,
            error: Some(error),
        }) => {
            assert_eq!(error.error, RegistrationErrorCode::InvalidClientMetadata);
            assert!(
                error
                    .error_description
                    .as_deref()
                    .is_some_and(|text| text.contains("hosts no Apps")),
                "{error:?}"
            );
        }
        other => panic!("expected the app origin to be refused, got {other:?}"),
    }
    // The installation's registration secret is the initial access token.
    let unauthorized = registration_client(
        &http,
        &registration_endpoint,
        "not-the-registration-secret",
        &server_endpoint,
        ServerKeyPair::generate().unwrap(),
    );
    assert!(matches!(
        unauthorized.register().await,
        Err(ClientError::Rejected {
            status: reqwest::StatusCode::UNAUTHORIZED,
            ..
        })
    ));

    // The member role reads ordinary readings but no sensitive resource; the admin
    // role reads both. Neither reads a resource the server did not declare.
    let member = hub.caller("member").connect(&http, &hub).await;
    let admin = hub.caller("admin").connect(&http, &hub).await;
    let listed = member.list_all_resources().await.unwrap();
    assert!(
        listed
            .iter()
            .any(|resource| resource.uri == "observatory://readings"),
        "the registered server's resources are listed through the Hub"
    );
    assert!(read(&member, READING).await.is_ok());
    assert!(read(&member, CONTRACT).await.is_err());
    assert!(read(&admin, CONTRACT).await.is_ok());
    assert!(read(&member, DOCUMENTS).await.is_err());
    assert!(read(&admin, DOCUMENTS).await.is_err());

    // A skill is offered only to a caller who may read every one of its files: this
    // registration makes the skill's reference sensitive, so the member is offered nothing
    // and the admin the skill, whose files read with the digests its manifest names.
    assert!(member.list_all_skills().await.unwrap().is_empty());
    assert!(
        member
            .get_skill(GetSkillRequestParams::new(SKILL))
            .await
            .is_err()
    );
    assert!(read(&member, SKILL).await.is_ok());
    assert!(read(&member, SKILL_REFERENCE).await.is_err());
    let skills = admin.list_all_skills().await.unwrap();
    assert_eq!(
        skills
            .iter()
            .map(|skill| skill.uri.as_str())
            .collect::<Vec<_>>(),
        [SKILL]
    );
    let got = admin
        .get_skill(GetSkillRequestParams::new(SKILL))
        .await
        .unwrap();
    assert_eq!(got.skill, skills[0], "skills/get answers the listed entry");
    let SkillResources::Files(files) = &got.skill.resources else {
        panic!("a full manifest")
    };
    assert_eq!(files.len(), 2);
    for file in files {
        let read = read(&admin, &file.uri).await.unwrap();
        let ResourceContents::TextResourceContents { text, .. } = &read.contents[0] else {
            panic!("{} reads as text", file.uri)
        };
        file.verify(text.as_bytes()).unwrap();
    }
    // The Hub's own skills are served to a Computer's own client alone.
    assert!(read(&admin, "skill://veoveo/home/SKILL.md").await.is_err());
    assert_eq!(
        *fixture.key_ids.lock().unwrap(),
        BTreeSet::from([signing_key_id.as_str().to_owned()]),
        "every forwarded token is signed by the signing key alone"
    );
    let forwarded = fixture.forwarded.lock().unwrap().clone();
    let member_permissions = forwarded
        .iter()
        .find(|identity| identity.client.as_str() == "acceptance-member")
        .expect("the server saw a member request")
        .permissions
        .iter()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        member_permissions,
        BTreeSet::from(["observatory.readings.read".to_owned()]),
        "a member's forwarded token carries no sensitive permission"
    );
    assert!(forwarded.iter().any(|identity| {
        identity.client.as_str() == "acceptance-admin"
            && identity
                .permissions
                .iter()
                .any(|permission| permission.as_str() == "observatory.contract.read")
    }));

    // An idle installation writes nothing: once housekeeping has seen the server's
    // instance, its rounds leave the live registration's row version as it is.
    let settled = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let rows = row_versions(&db).await;
            if rows.iter().all(|(_, _, orphaned_at)| orphaned_at.is_none()) {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("housekeeping keeps an orphan mark on a live registration");
    tokio::time::sleep(HOUSEKEEPING_INTERVAL * 3 + Duration::from_secs(1)).await;
    assert_eq!(
        row_versions(&db).await,
        settled,
        "housekeeping wrote a live registration"
    );

    // A second registration of the same server under the pinned key receives its own
    // login, and deregistration drops that login.
    let replica = registration_client(
        &http,
        &registration_endpoint,
        registration_secret,
        &server_endpoint,
        replica_key,
    );
    let second = replica.register().await.unwrap();
    let second_grant = second.database().unwrap().clone();
    assert_ne!(second_grant.username, grant.username);
    connect(&second_grant).await.close().await;
    assert!(role_exists(&db, &second_grant).await);
    replica.deregister(second).await.unwrap();
    assert!(!role_exists(&db, &second_grant).await);
    assert!(
        try_connect(&second_grant).await.is_err(),
        "a dropped login cannot connect"
    );
    assert!(read(&admin, READING).await.is_ok());

    // The process ends without deregistering: its instance's lock is released, and
    // after the grace period the Hub removes the registration and its login.
    drop(instance);
    server.close().await;
    let removed = tokio::time::timeout(Duration::from_secs(30), async {
        while role_exists(&db, &grant).await {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await;
    assert!(
        removed.is_ok(),
        "the Hub kept a registration without a live process"
    );
    let routed_out = tokio::time::timeout(Duration::from_secs(10), async {
        while read(&admin, READING).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await;
    assert!(routed_out.is_ok(), "an ended registration still routes");
    assert!(matches!(
        client.read(&registration).await,
        Err(ClientError::Rejected {
            status: reqwest::StatusCode::UNAUTHORIZED,
            ..
        })
    ));
    member.cancel().await.unwrap();
    admin.cancel().await.unwrap();
    drop(hub);
}

/// The forwarded-token keys at the `jwks_uri` of the Hub issuer's metadata.
async fn published_keys(http: &reqwest::Client, hub: &Hub) -> MlDsa87JwkSet {
    let metadata: serde_json::Value = http
        .get(format!(
            "{}/.well-known/oauth-authorization-server",
            hub.base
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    http.get(metadata["jwks_uri"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn read(
    client: &RunningService<RoleClient, ()>,
    uri: &str,
) -> Result<rmcp::model::ReadResourceResult, rmcp::service::ServiceError> {
    client
        .read_resource(ReadResourceRequestParams::new(uri.to_owned()))
        .await
}

async fn try_connect(grant: &DatabaseGrant) -> Result<PlatformStore, veoveo_store::StoreError> {
    let config = StoreConfig::builder(grant.url.as_str(), grant.password.clone())
        .username(grant.username.as_str())
        .max_connections(2)
        .build()?;
    PlatformStore::connect(config).await
}

async fn connect(grant: &DatabaseGrant) -> PlatformStore {
    try_connect(grant)
        .await
        .expect("the registration grant connects")
}

/// Each registration's client, row version and orphan mark.
async fn row_versions(db: &TestDb) -> Vec<(String, String, Option<DateTime<Utc>>)> {
    sqlx::query_file!("tests/registration/row_versions.sql")
        .fetch_all(db.a.pool())
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.client_id, row.version, row.orphaned_at))
        .collect()
}

async fn role_exists(db: &TestDb, grant: &DatabaseGrant) -> bool {
    sqlx::query_file_scalar!(
        "tests/registration/role_exists.sql",
        grant.username.as_str()
    )
    .fetch_one(db.a.pool())
    .await
    .unwrap()
}

fn registration_client(
    http: &reqwest::Client,
    endpoint: &url::Url,
    secret: &str,
    server_endpoint: &str,
    key: ServerKeyPair,
) -> RegistrationClient {
    let authorization: AuthorizationDeclaration = serde_json::from_value(serde_json::json!({
        "permissions": [
            { "permission": "observatory.readings.read", "resource": "observatory.reading", "access": "read" },
            { "permission": "observatory.contract.read", "resource": "observatory.contract", "access": "read", "risks": ["sensitive"] }
        ],
        "requirements": {
            "resources": {
                "observatory://readings": {"kind":"permission", "permission":"observatory.readings.read"},
                "observatory://contract": {"kind":"permission", "permission":"observatory.contract.read"},
                "skill://observatory/read-readings/SKILL.md": {"kind":"authenticated"},
                "skill://observatory/read-readings/references/units.md": {"kind":"permission", "permission":"observatory.contract.read"}
            },
            "resourceTemplates": {
                "observatory://reading/{reading_id}": {"kind":"permission", "permission":"observatory.readings.read"}
            }
        }
    }))
    .unwrap();
    let metadata = ClientMetadata::new(
        key.public_key().clone(),
        RegistrationDeclaration {
            deployment: veoveo_hub_sdk::DeploymentId::new(),
            slug: ServerSlug::parse("observatory").unwrap(),
            uri_scheme: ResourceScheme::parse("observatory").unwrap(),
            version: ServerVersion::new("0.1.0").unwrap(),
            endpoint: ServerEndpoint::new(url::Url::parse(server_endpoint).unwrap()).unwrap(),
            surfaces: None,
        },
        authorization,
    )
    .unwrap();
    RegistrationClient::new(
        http.clone(),
        endpoint.clone(),
        SecretString::from(secret.to_owned()),
        key,
        metadata,
    )
    .unwrap()
}

/// A registration of `beacon` that declares `surfaces`, in MCP Discover's camelCase,
/// with an authenticated app origin requirement when it declares an app origin.
fn surfaces_client(
    http: &reqwest::Client,
    endpoint: &url::Url,
    secret: &str,
    server_endpoint: &str,
    surfaces: serde_json::Value,
) -> RegistrationClient {
    let key = ServerKeyPair::generate().unwrap();
    let requirements = if surfaces["appOrigin"] == true {
        serde_json::json!({"appOrigin": {"kind": "authenticated"}})
    } else {
        serde_json::json!({})
    };
    let authorization: AuthorizationDeclaration = serde_json::from_value(
        serde_json::json!({ "permissions": [], "requirements": requirements }),
    )
    .unwrap();
    let metadata = ClientMetadata::new(
        key.public_key().clone(),
        RegistrationDeclaration {
            deployment: veoveo_hub_sdk::DeploymentId::new(),
            slug: ServerSlug::parse("beacon").unwrap(),
            uri_scheme: ResourceScheme::parse("beacon").unwrap(),
            version: ServerVersion::new("0.1.0").unwrap(),
            endpoint: ServerEndpoint::new(
                url::Url::parse(&server_endpoint.replace("/observatory/", "/beacon/")).unwrap(),
            )
            .unwrap(),
            surfaces: Some(serde_json::from_value(surfaces).unwrap()),
        },
        authorization,
    )
    .unwrap();
    RegistrationClient::new(
        http.clone(),
        endpoint.clone(),
        SecretString::from(secret.to_owned()),
        key,
        metadata,
    )
    .unwrap()
}

/// A registration that claims the reserved `slug`, with no permissions of its own.
fn reserved_slug_client(
    http: &reqwest::Client,
    endpoint: &url::Url,
    secret: &str,
    server_endpoint: &str,
    slug: &str,
) -> RegistrationClient {
    let key = ServerKeyPair::generate().unwrap();
    let authorization: AuthorizationDeclaration =
        serde_json::from_value(serde_json::json!({ "permissions": [], "requirements": {} }))
            .unwrap();
    let metadata = ClientMetadata::new(
        key.public_key().clone(),
        RegistrationDeclaration {
            deployment: veoveo_hub_sdk::DeploymentId::new(),
            slug: ServerSlug::parse(slug).unwrap(),
            uri_scheme: ResourceScheme::parse(slug).unwrap(),
            version: ServerVersion::new("0.1.0").unwrap(),
            endpoint: ServerEndpoint::new(url::Url::parse(server_endpoint).unwrap()).unwrap(),
            surfaces: None,
        },
        authorization,
    )
    .unwrap();
    RegistrationClient::new(
        http.clone(),
        endpoint.clone(),
        SecretString::from(secret.to_owned()),
        key,
        metadata,
    )
    .unwrap()
}

/// The fixture server verifies the Hub's forwarded token and records what it
/// granted. The native typed host admits the verified identity for each route.
#[derive(Clone, Default)]
struct Fixture {
    verifier: Arc<Mutex<Option<HubInternalTokenVerifier>>>,
    forwarded: Arc<Mutex<Vec<HubInternalIdentity>>>,
    /// The `kid` of every verified token.
    key_ids: Arc<Mutex<BTreeSet<String>>>,
}

async fn authenticate(
    State(fixture): State<Fixture>,
    mut request: Request,
    next: Next,
) -> Response {
    let bearer = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::to_owned);
    let verified = bearer.and_then(|bearer| {
        let identity = fixture
            .verifier
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|verifier| verifier.verify(&bearer).ok())?;
        let key_id = veoveo_jose::Jws::parse(&bearer)
            .ok()?
            .header()
            .kid
            .clone()?;
        Some((identity, key_id))
    });
    let Some((identity, key_id)) = verified else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    fixture.forwarded.lock().unwrap().push(identity.clone());
    fixture.key_ids.lock().unwrap().insert(key_id);
    request.extensions_mut().insert(identity);
    next.run(request).await
}

trait Connect {
    async fn connect(&self, http: &reqwest::Client, hub: &Hub) -> RunningService<RoleClient, ()>;
}

impl Connect for LocalCaller {
    /// RFC 7523 client credentials, then an MCP session on the local profile.
    async fn connect(&self, http: &reqwest::Client, hub: &Hub) -> RunningService<RoleClient, ()> {
        let token = hub.access_token(http, self).await;
        ().serve_with_lifecycle(
            StreamableHttpClientTransport::from_config(
                StreamableHttpClientTransportConfig::with_uri(hub.installation.resource.clone())
                    .auth_header(token),
            ),
            ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            },
        )
        .await
        .unwrap()
    }
}

mod scoped_skills {
    use super::*;
    use rmcp::model::PaginatedRequestParams;
    use serde_json::json;
    use std::sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering},
    };
    use veoveo_hub_sdk::{
        calls::{ACCESS_TOKEN_TOKEN_TYPE, ProviderContract},
        docs::ServerDocs,
        hosting::{CATALOG_PAGE_SIZE, DomainServer, Hosted, RoutePolicy, Routes, hub_identity},
        registration::{Access, PermissionDefinition},
        server_contract::{McpServerContract, McpServerSetup},
        skills::{ScopedSkill, ServerSkills, SkillPackageId},
    };
    use veoveo_hub_sdk_fixture::NoScope;

    struct Publisher;
    impl ProviderContract for Publisher {
        fn slug() -> ServerSlug {
            ServerSlug::parse("catalog").unwrap()
        }
    }

    #[derive(Clone)]
    struct Catalog {
        team_grant: Arc<AtomicBool>,
        paginate: Arc<AtomicBool>,
    }

    #[derive(
        Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, veoveo_types::Vocabulary,
    )]
    enum Permission {
        #[vocabulary(rename = "catalog.skills.read")]
        Read,
    }

    impl PermissionDefinition for Permission {
        fn resource(self) -> &'static str {
            "catalog.skills"
        }

        fn access(self) -> Access {
            Access::Read
        }
    }

    fn package(key: &str) -> ScopedSkill {
        let body = format!(
            "---\nname: navigation\ndescription: Navigation for this package.\n---\n\n{key}\n"
        );
        ScopedSkill::from_files(
            SkillPackageId::parse(key).unwrap(),
            "navigation",
            [
                ("SKILL.md".to_owned(), body.into_bytes()),
                ("references/route.md".to_owned(), key.as_bytes().to_vec()),
            ],
        )
        .unwrap()
    }

    fn may_read_team(domain: &Catalog, identity: &HubInternalIdentity) -> bool {
        identity.actor.subject.as_str() == "acceptance-admin"
            && domain.team_grant.load(Ordering::Acquire)
    }

    static STATIC_FILES: [veoveo_skills::EmbeddedFile; 1] = [veoveo_skills::EmbeddedFile {
        path: "SKILL.md",
        bytes: b"---\nname: handbook\ndescription: This is the publisher handbook.\n---\n",
        digest: "sha256:a23c47cd3b5ffacc91fb50e293c39c5c9de66f3b27228660885a927c516310df",
        size: 68,
    }];
    static STATIC_SKILLS: [veoveo_skills::EmbeddedSkill; 1] = [veoveo_skills::EmbeddedSkill {
        name: "handbook",
        frontmatter: r#"{"name":"handbook","description":"This is the publisher handbook."}"#,
        files: &STATIC_FILES,
    }];

    struct Contract;
    impl McpServerContract for Contract {
        type Server = Catalog;
        type Provider = Publisher;
        type Scope = NoScope;

        fn scheme() -> ResourceScheme {
            ResourceScheme::parse("catalog").unwrap()
        }

        fn scopes() -> &'static [NoScope] {
            &[]
        }

        fn documents() -> &'static ServerDocs {
            static DOCS: LazyLock<ServerDocs> = LazyLock::new(|| {
                ServerDocs::new(Publisher::slug())
                    .with_doc("agents", "Agents", "# Agents")
                    .with_doc("design", "Design", "# Design")
            });
            &DOCS
        }

        fn skills() -> &'static ServerSkills {
            static SKILLS: LazyLock<ServerSkills> = LazyLock::new(|| {
                ServerSkills::embedded(Publisher::slug(), &STATIC_SKILLS).unwrap()
            });
            &SKILLS
        }

        fn server_config() -> rmcp::model::ServerConfig {
            let mut info = rmcp::model::ServerConfig::default();
            info.server_info = rmcp::model::Implementation::new("catalog", "1");
            info
        }
    }

    impl DomainServer for Catalog {
        type Contract = Contract;

        fn setup() -> &'static McpServerSetup<Contract> {
            static SETUP: LazyLock<McpServerSetup<Contract>> =
                LazyLock::new(|| McpServerSetup::new().unwrap());
            &SETUP
        }

        fn routes() -> &'static Routes<Self> {
            static ROUTES: LazyLock<Routes<Catalog>> =
                LazyLock::new(|| {
                    Routes::<Catalog>::builder(RoutePolicy::Authenticated)
                        .calls_hub()
                        .scoped_skills(
                            RoutePolicy::permission(Permission::Read).unwrap(),
                            |domain, context| async move {
                                let mut manifests = vec![package("shared").manifest()];
                                if domain.paginate.load(Ordering::Acquire) {
                                    manifests.extend((0..CATALOG_PAGE_SIZE).map(|index| {
                                        package(&format!("batch-{index:03}")).manifest()
                                    }));
                                }
                                if may_read_team(&domain, &hub_identity(&context)?) {
                                    manifests.push(package("team").manifest());
                                }
                                Ok(manifests)
                            },
                            |domain, address, context| async move {
                                if address.name() != "navigation" {
                                    return Ok(None);
                                }
                                Ok(match address.package().map(SkillPackageId::as_str) {
                                    Some("shared") => Some(package("shared")),
                                    Some(key)
                                        if domain.paginate.load(Ordering::Acquire)
                                            && key
                                                .strip_prefix("batch-")
                                                .and_then(|index| index.parse::<usize>().ok())
                                                .is_some_and(|index| {
                                                    key == format!("batch-{index:03}")
                                                        && index < CATALOG_PAGE_SIZE
                                                }) =>
                                    {
                                        Some(package(key))
                                    }
                                    Some("team")
                                        if may_read_team(&domain, &hub_identity(&context)?) =>
                                    {
                                        Some(package("team"))
                                    }
                                    _ => None,
                                })
                            },
                        )
                        .build()
                });
            &ROUTES
        }
    }

    #[tokio::test]
    async fn routed_scoped_skills_revoke_without_a_hub_generation_change() {
        tokio::time::timeout(Duration::from_secs(90), probe())
            .await
            .expect("scoped skill qualification timed out");
    }

    async fn probe() {
        let _ = veoveo_hub_sdk::tls::install();
        let directory = tempfile::tempdir().unwrap();
        let db = TestDb::new().await;
        let hub = Hub::start(directory.path(), &db, Duration::from_secs(30)).await;
        let http = reqwest::Client::new();
        let team_grant = Arc::new(AtomicBool::new(true));
        let paginate = Arc::new(AtomicBool::new(false));
        let online = Arc::new(AtomicBool::new(true));
        let provider = Catalog {
            team_grant: team_grant.clone(),
            paginate: paginate.clone(),
        };
        let mut process = None;
        let slug = Publisher::slug();
        let upstream = servers::serve_wrapped(
            &hub,
            &http,
            slug.as_str(),
            Catalog::routes().authorization(),
            |router| {
                router.layer(axum::middleware::from_fn_with_state(
                    online.clone(),
                    |State(online): State<Arc<AtomicBool>>, request: Request, next: Next| async move {
                        if online.load(Ordering::Acquire) {
                            next.run(request).await
                        } else {
                            StatusCode::SERVICE_UNAVAILABLE.into_response()
                        }
                    },
                ))
            },
            async |registration, _, _| {
                let server = connect(registration.database().unwrap()).await;
                let instance = Instance::start(&server, &slug).await.unwrap();
                process = Some((server, instance));
                servers::hosted::<Catalog>(registration, &http)
                    .handler(move || Hosted::new(provider.clone()))
                    .build()
            },
        )
        .await;

        let admin = hub.caller("admin").connect(&http, &hub).await;
        let member = hub.caller("member").connect(&http, &hub).await;
        let private = "skill://catalog/~package/team/navigation/SKILL.md";
        let attachment = "skill://catalog/~package/team/navigation/references/route.md";
        let shared = "skill://catalog/~package/shared/navigation/SKILL.md";
        let static_skill = "skill://catalog/handbook/SKILL.md";
        let first = member.list_all_skills().await.unwrap();
        assert!(first.iter().any(|skill| skill.uri == static_skill));
        assert!(first.iter().any(|skill| skill.uri == shared));
        assert!(first.iter().all(|skill| skill.uri != private));
        let list = admin.list_all_skills_with_cache_hint().await.unwrap();
        assert_eq!(list.ttl_ms, Some(0));
        assert!(
            list.items.iter().any(|skill| skill.uri == private),
            "{list:?}"
        );
        assert!(
            list.items.iter().any(|skill| skill.uri == shared),
            "{list:?}"
        );
        let denied = member.list_all_skills().await.unwrap();
        assert!(denied.iter().any(|skill| skill.uri == shared), "{denied:?}");
        assert!(denied.iter().all(|skill| skill.uri != private));
        assert!(
            member
                .get_skill(GetSkillRequestParams::new(private))
                .await
                .is_err()
        );
        assert!(read(&member, attachment).await.is_err());
        let manifest = admin
            .get_skill(GetSkillRequestParams::new(private))
            .await
            .unwrap()
            .skill;
        let SkillResources::Files(files) = manifest.resources else {
            panic!("scoped packages are fully digested");
        };
        let read_result = read(&admin, attachment).await.unwrap();
        let ResourceContents::TextResourceContents { text, .. } = &read_result.contents[0] else {
            panic!("route is UTF-8");
        };
        files
            .iter()
            .find(|file| file.uri == attachment)
            .unwrap()
            .verify(text.as_bytes())
            .unwrap();

        let (status, exchange) = servers::exchange(
            &hub,
            &http,
            &upstream,
            (&upstream.bearers.last(), ACCESS_TOKEN_TOKEN_TYPE),
            Some(json!([{"type": "https://veoveo.ai/oauth/permissions", "actions": []}])),
            Some(&hub.installation.resource),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let delegated =
            servers::mcp_client(&hub, exchange["access_token"].as_str().unwrap().to_owned()).await;
        let narrowed = delegated.list_all_skills().await.unwrap();
        assert!(narrowed.iter().any(|skill| skill.uri == static_skill));
        assert!(narrowed.iter().all(|skill| skill.uri != private));
        assert!(narrowed.iter().all(|skill| skill.uri != shared));
        assert!(
            delegated
                .get_skill(GetSkillRequestParams::new(private))
                .await
                .is_err()
        );
        assert!(
            delegated
                .read_resource(ReadResourceRequestParams::new(attachment))
                .await
                .is_err()
        );

        paginate.store(true, Ordering::Release);
        let first = admin.list_skills(None).await.unwrap();
        assert_eq!(first.skills.len(), CATALOG_PAGE_SIZE);
        assert!(first.skills.iter().all(|skill| skill.uri != private));
        let continuation = PaginatedRequestParams::default().with_cursor(first.next_cursor);
        assert!(continuation.cursor.is_some());
        let before = admin.list_skills(Some(continuation.clone())).await.unwrap();
        assert!(before.skills.iter().any(|skill| skill.uri == private));

        // The provider revokes its source-side grant. The same Hub client and
        // registration stay connected, with no installation update or invalidation.
        team_grant.store(false, Ordering::Release);
        let after = admin.list_skills(Some(continuation)).await.unwrap();
        assert_eq!(after.ttl_ms, Some(0));
        assert!(after.skills.iter().any(|skill| skill.uri == shared));
        assert!(after.skills.iter().all(|skill| skill.uri != private));
        paginate.store(false, Ordering::Release);
        let now = admin.list_all_skills_with_cache_hint().await.unwrap();
        assert_eq!(now.ttl_ms, Some(0));
        assert!(now.items.iter().any(|skill| skill.uri == shared));
        assert!(now.items.iter().all(|skill| skill.uri != private));
        assert!(
            admin
                .get_skill(GetSkillRequestParams::new(private))
                .await
                .is_err()
        );
        assert!(read(&admin, attachment).await.is_err());

        // Fetch a visible private catalog, then disconnect the same provider
        // without changing the Hub catalog. A failed refresh cannot serve it.
        team_grant.store(true, Ordering::Release);
        let republished = admin.list_all_skills().await.unwrap();
        assert!(republished.iter().any(|skill| skill.uri == private));
        online.store(false, Ordering::Release);
        match admin.list_all_skills().await {
            Err(_) => {}
            Ok(available) => assert!(available.iter().all(|skill| skill.uri != private)),
        }
        let (server, instance) = process.unwrap();
        instance.shutdown().await.unwrap();
        server.close().await;
    }
}
