//! One URL names a file of a Lore repository for every reader, against the hosted process.
//! A person through one profile, another person through a second profile, and a server's
//! token exchanged for its caller read the same file, folder and tree URLs, which name no
//! profile. Each gets the same answer, and Lore is read with that reader's own Lore token.
//! Every Lore route admits those three bearers and refuses none, a token for another
//! audience and a forged signature. Lore is a fake over TLS serving one synthetic branch:
//! its tip, its tree and the bytes of one file, which are fixture data and no model. No Lore
//! server is involved.
#[path = "support/database.rs"]
mod database;
#[path = "support/hub.rs"]
mod hub;
#[path = "support/servers.rs"]
mod servers;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    extract::{Path, State},
    http::{
        HeaderMap, StatusCode,
        header::{AUTHORIZATION, CONTENT_RANGE, RANGE},
    },
    response::{IntoResponse, Response as HttpResponse},
    routing::get,
};
use base64::Engine as _;
use chrono::Utc;
use hub::Hub;
use lore_proto::lore::{
    model::v1::{Address, Branch},
    revision::v1::{
        BranchCreateRequest, BranchCreateResponse, BranchDeleteRequest, BranchDeleteResponse,
        BranchGetRequest, BranchGetResponse, BranchListRequest, BranchListResponse,
        BranchMetadataGetRequest, BranchMetadataGetResponse, BranchMetadataSetRequest,
        BranchMetadataSetResponse, BranchPushRequest, BranchPushResponse, RevisionListRequest,
        RevisionListResponse, branch_get_request,
        revision_service_server::{RevisionService, RevisionServiceServer},
    },
    thin_client::v1::{
        ContentDiffRequest, ContentDiffResponse, NodeType, RevisionDiffRequest,
        RevisionDiffResponse, RevisionInfoRequest, RevisionInfoResponse, RevisionTreeHeader,
        RevisionTreeRequest, RevisionTreeResponse, TreeNode, revision_tree_request,
        revision_tree_response,
        thin_client_service_server::{ThinClientService, ThinClientServiceServer},
    },
};
use reqwest::Method;
use rmcp::model::CallToolRequestParams;
use serde_json::{Value, json};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};
use veoveo_hub::{
    contract::PrincipalDisplayName,
    person::{Email, Person},
    store::HubStore,
};
use veoveo_hub_sdk_fixture::ledger::{self, LedgerDomain, LedgerTasks};
use veoveo_types::{PrincipalId, TenantId};

const RESOURCE: &str = "https://native.example/source";
const SECRET: &str = "synthetic-native-factory-secret";
/// The repository both people may read.
const REPOSITORY: &str = "0123456789abcdef0123456789abcdef";
/// The one file's bytes: synthetic fixture data.
const MODEL: &[u8] = b"synthetic file bytes";
const MODEL_PATH: &str = "models/craft.glb";

/// The branch tip's revision.
fn revision() -> String {
    "7e".repeat(32)
}

/// The content address of the file, as Lore's content route names it: hash, then context.
fn model_address() -> String {
    format!("{}-{REPOSITORY}", "5a".repeat(32))
}

/// The branch tip's tree: a folder holding the file, and another file at the top level.
fn nodes() -> Vec<TreeNode> {
    let file = |path: &str, hash: u8, size: usize| TreeNode {
        path: path.to_owned(),
        node_type: NodeType::File as i32,
        address: Some(Address {
            hash: vec![hash; 32].into(),
            context: hex::decode(REPOSITORY).unwrap().into(),
        }),
        size: size as u64,
        ..TreeNode::default()
    };
    vec![
        TreeNode {
            path: "models".to_owned(),
            node_type: NodeType::Directory as i32,
            ..TreeNode::default()
        },
        file(MODEL_PATH, 0x5a, MODEL.len()),
        file("notes.txt", 0x6b, 5),
    ]
}

/// The claims of a token, read without verifying it: the fake records whose Lore token each
/// read carried.
fn claims(token: &str) -> Value {
    token
        .split('.')
        .nth(1)
        .and_then(|payload| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .ok()
        })
        .and_then(|payload| serde_json::from_slice(&payload).ok())
        .unwrap_or(Value::Null)
}

type Answers<T> = tokio_stream::Iter<std::vec::IntoIter<Result<T, Status>>>;

/// A fake Lore: the branch `main` of [`REPOSITORY`], its tree and the content of
/// [`MODEL_PATH`]. It records the subject of the Lore token of each content read.
#[derive(Clone, Default)]
struct FakeLore {
    readers: Arc<Mutex<Vec<String>>>,
}

impl FakeLore {
    /// Serve the fake's gRPC services and its HTTP content route over TLS on one loopback
    /// port, with a certificate for 127.0.0.1 that a new authority signs. Returns its
    /// `host:port` and the authority's PEM.
    async fn serve() -> (Self, String, String) {
        let authority_key = rcgen::KeyPair::generate().unwrap();
        let mut authority = rcgen::CertificateParams::new(Vec::new()).unwrap();
        authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        authority
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Fake Lore authority");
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
        let lore = Self::default();
        let content = axum::Router::new()
            .route("/v1/repository/{id}/content/{address}", get(content))
            .with_state(lore.clone());
        let routes = tonic::service::Routes::from(content)
            .add_service(RevisionServiceServer::new(lore.clone()))
            .add_service(ThinClientServiceServer::new(lore.clone()));
        let tls = tonic::transport::ServerTlsConfig::new().identity(
            tonic::transport::Identity::from_pem(certificate.pem(), key.serialize_pem()),
        );
        tokio::spawn(
            tonic::transport::Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_routes(routes)
                .serve_with_incoming(TcpListenerStream::new(listener)),
        );
        (lore, address.to_string(), authority_certificate.pem())
    }

    /// The subjects of the Lore tokens content was read with since the last call.
    fn readers(&self) -> Vec<String> {
        std::mem::take(&mut *self.readers.lock().unwrap())
    }
}

/// A request in [`REPOSITORY`]'s partition with a bearer, as the Hub sends Lore's.
fn admitted<T>(request: &Request<T>) -> Result<(), Status> {
    let bearer = request
        .metadata()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if bearer.is_none() {
        return Err(Status::unauthenticated("no bearer"));
    }
    let partition = request
        .metadata()
        .get_bin("lore-partition-bin")
        .and_then(|value| value.to_bytes().ok());
    if partition.as_deref() != Some(&hex::decode(REPOSITORY).unwrap()[..]) {
        return Err(Status::permission_denied("another partition"));
    }
    Ok(())
}

/// `GET /v1/repository/{id}/content/{address}`: the file's bytes, or its first byte.
async fn content(
    State(lore): State<FakeLore>,
    Path((id, address)): Path<(String, String)>,
    headers: HeaderMap,
) -> HttpResponse {
    let Some(bearer) = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let subject = claims(bearer)["sub"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    lore.readers.lock().unwrap().push(subject);
    if id != REPOSITORY || address != model_address() {
        return StatusCode::NOT_FOUND.into_response();
    }
    match headers.get(RANGE).map(|value| value.to_str().unwrap()) {
        None => MODEL.into_response(),
        Some("bytes=0-0") => (
            StatusCode::PARTIAL_CONTENT,
            [(CONTENT_RANGE, format!("bytes 0-0/{}", MODEL.len()))],
            &MODEL[..1],
        )
            .into_response(),
        Some(_) => StatusCode::RANGE_NOT_SATISFIABLE.into_response(),
    }
}

#[tonic::async_trait]
impl RevisionService for FakeLore {
    async fn branch_get(
        &self,
        request: Request<BranchGetRequest>,
    ) -> Result<Response<BranchGetResponse>, Status> {
        admitted(&request)?;
        match request.into_inner().query {
            Some(branch_get_request::Query::Name(name)) if name == "main" => {
                Ok(Response::new(BranchGetResponse {
                    branch: Some(Branch {
                        id: vec![0x11; 16].into(),
                        name,
                        latest: hex::decode(revision()).unwrap().into(),
                        ..Branch::default()
                    }),
                }))
            }
            _ => Err(Status::not_found("no such branch")),
        }
    }

    async fn branch_create(
        &self,
        _: Request<BranchCreateRequest>,
    ) -> Result<Response<BranchCreateResponse>, Status> {
        Err(Status::unimplemented("branch_create"))
    }

    async fn branch_delete(
        &self,
        _: Request<BranchDeleteRequest>,
    ) -> Result<Response<BranchDeleteResponse>, Status> {
        Err(Status::unimplemented("branch_delete"))
    }

    type BranchListStream = Answers<BranchListResponse>;

    async fn branch_list(
        &self,
        _: Request<BranchListRequest>,
    ) -> Result<Response<Self::BranchListStream>, Status> {
        Err(Status::unimplemented("branch_list"))
    }

    async fn branch_push(
        &self,
        _: Request<BranchPushRequest>,
    ) -> Result<Response<BranchPushResponse>, Status> {
        Err(Status::unimplemented("branch_push"))
    }

    async fn branch_metadata_get(
        &self,
        _: Request<BranchMetadataGetRequest>,
    ) -> Result<Response<BranchMetadataGetResponse>, Status> {
        Err(Status::unimplemented("branch_metadata_get"))
    }

    async fn branch_metadata_set(
        &self,
        _: Request<BranchMetadataSetRequest>,
    ) -> Result<Response<BranchMetadataSetResponse>, Status> {
        Err(Status::unimplemented("branch_metadata_set"))
    }

    async fn revision_list(
        &self,
        _: Request<RevisionListRequest>,
    ) -> Result<Response<RevisionListResponse>, Status> {
        Err(Status::unimplemented("revision_list"))
    }
}

#[tonic::async_trait]
impl ThinClientService for FakeLore {
    type RevisionTreeStream = Answers<RevisionTreeResponse>;

    /// The tip's entries under the prefix, to the depth asked, after a header naming the
    /// revision; a prefix naming no folder is not found after the header, as Lore has it.
    async fn revision_tree(
        &self,
        request: Request<RevisionTreeRequest>,
    ) -> Result<Response<Self::RevisionTreeStream>, Status> {
        admitted(&request)?;
        let message = request.into_inner();
        let tip = hex::decode(revision()).unwrap();
        if !matches!(
            &message.query,
            Some(revision_tree_request::Query::Signature(signature)) if signature[..] == tip[..]
        ) {
            return Err(Status::not_found("no such revision"));
        }
        let header = RevisionTreeResponse {
            payload: Some(revision_tree_response::Payload::Header(
                RevisionTreeHeader {
                    signature: tip.into(),
                    ..RevisionTreeHeader::default()
                },
            )),
        };
        let prefix = message.path_prefix.as_deref();
        let mut answers = vec![Ok(header)];
        if let Some(folder) = prefix
            && !nodes()
                .iter()
                .any(|node| node.path == folder && node.node_type == NodeType::Directory as i32)
        {
            answers.push(Err(Status::not_found("no such folder")));
            return Ok(Response::new(tokio_stream::iter(answers)));
        }
        for node in nodes() {
            let below = match prefix {
                None => Some(node.path.as_str()),
                Some(folder) => node
                    .path
                    .strip_prefix(folder)
                    .and_then(|rest| rest.strip_prefix('/')),
            };
            let shown = below.is_some_and(|below| {
                message
                    .max_depth
                    .is_none_or(|depth| below.split('/').count() as u32 <= depth)
            });
            if shown {
                answers.push(Ok(RevisionTreeResponse {
                    payload: Some(revision_tree_response::Payload::Node(node)),
                }));
            }
        }
        Ok(Response::new(tokio_stream::iter(answers)))
    }

    type ContentDiffStream = Answers<ContentDiffResponse>;

    async fn content_diff(
        &self,
        _: Request<ContentDiffRequest>,
    ) -> Result<Response<Self::ContentDiffStream>, Status> {
        Err(Status::unimplemented("content_diff"))
    }

    async fn revision_info(
        &self,
        _: Request<RevisionInfoRequest>,
    ) -> Result<Response<RevisionInfoResponse>, Status> {
        Err(Status::unimplemented("revision_info"))
    }

    type RevisionDiffStream = Answers<RevisionDiffResponse>;

    async fn revision_diff(
        &self,
        _: Request<RevisionDiffRequest>,
    ) -> Result<Response<Self::RevisionDiffStream>, Status> {
        Err(Status::unimplemented("revision_diff"))
    }
}

/// The fake Lore's deployment and repository; the member owns it and the admin may read
/// it. A second profile on the same authorization server, whose resource both acceptance
/// callers may ask a token for.
fn configure(config: &mut Value, lore: &str) {
    let issuer = config["authorizationServers"][0]["issuer"]
        .as_str()
        .unwrap()
        .to_owned();
    let assignment = |subject: &str, actions: Value| json!({"deployment":"source","repository":REPOSITORY,"tenant":"local","principal":format!("{issuer}#{subject}"),"actions":actions});
    config["lore"] = json!({
    "deployments":[{"id":"source","resourceName":"native-source","audience":RESOURCE,"endpoint":format!("grpcs://{lore}"),"httpEndpoint":format!("https://{lore}"),"authorizationServer":"local","policyVersion":"local","loginScopes":["native:login","offline_access"],"scopeTemplate":"source-{id}","resourceIdTemplate":"urc-{id}","tokenLifetimeSeconds":120}],
    "repositories":[{"deployment":"source","id":REPOSITORY,"tenant":"local","title":"models"}],
    "assignments":[
        assignment("acceptance-member", json!(["write", "owner"])),
        assignment("acceptance-admin", json!([])),
    ]});
    config["identityProviders"][0]["authorizationEndpoint"] =
        json!("https://identity.example/authorize");
    config["identityProviders"][0]["tokenEndpoint"] = json!("https://identity.example/token");
    let clients = config["oauthClients"].as_array_mut().unwrap();
    clients.push(json!({"id":"native-cli","authorizationServer":"local","invocationMode":"direct","allowedResources":[RESOURCE],"grantTypes":["device_authorization","refresh_token","token_exchange"],"authMethods":["none"],"allowedScopes":["native:login","offline_access"]}));
    config["secrets"].as_array_mut().unwrap().push(json!({"id":"native-client-secret","source":"env","purpose":"oauth_client_secret","locator":"VEOVEO_NATIVE_FIXTURE_SECRET","owner":{"kind":"hub"}}));
    config["oidcClients"] = json!([{"id":"native-broker","identityProvider":"local","authorizationServer":"local","allowedResources":[RESOURCE],"clientId":"synthetic-broker","redirectUri":"https://hub.example/oauth/callback","authMethod":"client_secret_post","credentialSecret":"native-client-secret","scopes":["openid"]}]);

    let local = config["profiles"][0]["protectedResource"]
        .as_str()
        .unwrap()
        .to_owned();
    let second_resource = local.replace("/mcp/local", "/mcp/second");
    let mut second = config["profiles"][0].clone();
    second["id"] = json!("second");
    second["protectedResource"] = json!(second_resource);
    config["profiles"].as_array_mut().unwrap().push(second);
    for client in config["oauthClients"].as_array_mut().unwrap() {
        let resources = client["allowedResources"].as_array_mut().unwrap();
        if resources.contains(&json!(local)) {
            resources.push(json!(second_resource));
        }
    }
}

/// The acceptance callers as their sign-ins record them.
async fn signed_in(store: &HubStore, issuer: &str) {
    for (subject, name, email) in [
        ("acceptance-member", "Member", "member@example.test"),
        ("acceptance-admin", "Admin", "admin@example.test"),
    ] {
        let person = Person {
            tenant: TenantId::parse("local").unwrap(),
            principal: PrincipalId::parse(format!("{issuer}#{subject}")).unwrap(),
            name: PrincipalDisplayName::new(name).unwrap(),
            email: Some(Email::parse(email).unwrap()),
        };
        store.record_person(&person, Utc::now()).await.unwrap();
    }
}

/// One answer of a files or tree route.
#[derive(Debug, PartialEq)]
struct Answer {
    status: reqwest::StatusCode,
    etag: Option<String>,
    revision: Option<String>,
    location: Option<String>,
    range: Option<String>,
    body: Vec<u8>,
}

async fn read(http: &reqwest::Client, url: &str, token: &str, headers: &[(&str, &str)]) -> Answer {
    let mut request = http.get(url).bearer_auth(token);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = request.send().await.unwrap();
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .map(|value| value.to_str().unwrap().to_owned())
    };
    assert_eq!(header("x-content-type-options").as_deref(), Some("nosniff"));
    Answer {
        status: response.status(),
        etag: header("etag"),
        revision: header("lore-revision"),
        location: header("content-location"),
        range: header("content-range"),
        body: response.bytes().await.unwrap().to_vec(),
    }
}

/// A client-credentials token of the acceptance caller `role` for `resource`.
async fn token_for(hub: &Hub, http: &reqwest::Client, role: &str, resource: &str) -> String {
    let caller = hub.caller(role);
    let client = Hub::client(caller);
    let assertion = hub
        .signer(caller)
        .assertion(&client, &hub.token_endpoint())
        .unwrap();
    let form = hub
        .client_credentials(&client, assertion.expose_secret())
        .with("resource", resource);
    let (status, _, body) = hub.request_token(http, &form).await;
    assert_eq!(status, reqwest::StatusCode::OK, "token response: {body}");
    body["access_token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn every_reader_reads_a_lore_file_at_one_url() {
    tokio::time::timeout(Duration::from_secs(180), qualify())
        .await
        .expect("the qualification finished in time");
}

async fn qualify() {
    let _ = veoveo_hub_sdk::tls::install();
    let directory = tempfile::tempdir().unwrap();
    let db = database::TestDb::new().await;
    // The Hub trusts the fake Lore's authority as its platform roots.
    let (lore, lore_address, lore_authority) = FakeLore::serve().await;
    let authority_file = directory.path().join("lore-ca.pem");
    std::fs::write(&authority_file, lore_authority).unwrap();
    let hub_directory = directory.path().join("hub");
    std::fs::create_dir(&hub_directory).unwrap();
    let hub = Hub::start_with(
        &hub_directory,
        &db,
        Duration::from_secs(60),
        &[
            ("VEOVEO_NATIVE_FIXTURE_SECRET", SECRET.to_owned()),
            ("SSL_CERT_FILE", authority_file.display().to_string()),
        ],
        |config| configure(config, &lore_address),
    )
    .await;
    let issuer = hub.control_plane().await["authorizationServers"][0]["issuer"]
        .as_str()
        .unwrap()
        .to_owned();
    signed_in(&HubStore::new(db.a.clone()), &issuer).await;
    let http = reqwest::Client::new();
    let local = format!("{}/mcp/local", hub.base);
    let second = format!("{}/mcp/second", hub.base);

    // Ledger calls the Hub for its caller: it exchanges the member's forwarded token for
    // no permissions, with the member's profile as the resource, as a server reading a
    // file for its caller does.
    let mut declaration = ledger::authorization().unwrap();
    declaration.calls_hub = true;
    let ledger = servers::serve(
        &hub,
        &http,
        "ledger",
        declaration,
        async |registration, _, _| {
            servers::hosted::<LedgerDomain>(registration, &http)
                .handler(|| ledger::hosted(LedgerTasks::default()))
                .build()
        },
    )
    .await;
    let member = token_for(&hub, &http, "member", &local).await;
    let called = servers::mcp_client(&hub, member.clone())
        .await
        .call_tool(CallToolRequestParams::new("ledger__inspect"))
        .await
        .unwrap();
    assert_ne!(called.is_error, Some(true), "{called:?}");
    let (status, exchanged) = servers::exchange(
        &hub,
        &http,
        &ledger,
        (
            &ledger.bearers.last(),
            veoveo_hub_sdk::calls::ACCESS_TOKEN_TOKEN_TYPE,
        ),
        Some(json!([{"type": "https://veoveo.ai/oauth/permissions", "actions": []}])),
        Some(&local),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{exchanged}");
    let exchanged = exchanged["access_token"].as_str().unwrap().to_owned();

    let readers = [
        ("the member through local", member),
        (
            "the admin through second",
            token_for(&hub, &http, "admin", &second).await,
        ),
        ("the member through Ledger's exchange", exchanged),
    ];
    let shared = |tail: &str| format!("{}/lore/repositories/{REPOSITORY}/{tail}", hub.base);
    let file = format!("files/main/{MODEL_PATH}");
    let etag = format!("\"{}\"", model_address());
    let canonical = format!(
        "/lore/repositories/{REPOSITORY}/files/@{}/{MODEL_PATH}",
        revision()
    );
    let mut subjects = Vec::new();
    let mut files = Vec::new();
    let mut listings = Vec::new();
    for (reader, token) in &readers {
        // The file: its bytes, its content address as its ETag, and the tip it was read at.
        let one = read(&http, &shared(&file), token, &[]).await;
        assert_eq!(one.status, reqwest::StatusCode::OK, "{reader}");
        assert_eq!(one.body, MODEL, "{reader}");
        assert_eq!(one.etag.as_deref(), Some(etag.as_str()), "{reader}");
        assert_eq!(one.revision, Some(revision()), "{reader}");
        assert_eq!(
            one.location.as_deref(),
            Some(canonical.as_str()),
            "{reader}"
        );
        files.push((reader, one));
        // Its first byte, as a server sniffing a file's kind reads it.
        let first = read(&http, &shared(&file), token, &[("range", "bytes=0-0")]).await;
        assert_eq!(
            first.status,
            reqwest::StatusCode::PARTIAL_CONTENT,
            "{reader}"
        );
        assert_eq!(first.body, &MODEL[..1], "{reader}");
        assert_eq!(
            first.location.as_deref(),
            Some(canonical.as_str()),
            "{reader}"
        );
        assert_eq!(
            first.range,
            Some(format!("bytes 0-0/{}", MODEL.len())),
            "{reader}"
        );
        // Unchanged since the reader's last read: answered without reading Lore's content.
        let unchanged = read(&http, &shared(&file), token, &[("if-none-match", &etag)]).await;
        assert_eq!(
            unchanged.status,
            reqwest::StatusCode::NOT_MODIFIED,
            "{reader}"
        );
        assert_eq!(unchanged.etag.as_deref(), Some(etag.as_str()), "{reader}");
        assert!(unchanged.location.is_none(), "{reader}");
        // Lore's content was read twice, each with the reader's own Lore token.
        let read_as = lore.readers();
        assert_eq!(read_as.len(), 2, "{reader}: {read_as:?}");
        assert!(
            read_as.iter().all(|subject| *subject == read_as[0]),
            "{reader}: {read_as:?}"
        );
        subjects.push(read_as[0].clone());

        // A folder's listing and the whole tree, by name.
        for (tail, field, names) in [
            ("files/main/models/", "name", vec!["craft.glb"]),
            ("files/main/", "name", vec!["models", "notes.txt"]),
            ("tree/main", "path", vec!["models", MODEL_PATH, "notes.txt"]),
        ] {
            let listed = read(&http, &shared(tail), token, &[]).await;
            assert_eq!(listed.status, reqwest::StatusCode::OK, "{reader} {tail}");
            assert_eq!(listed.revision, Some(revision()), "{reader} {tail}");
            assert!(listed.location.is_none(), "{reader} {tail}");
            let body: Value = serde_json::from_slice(&listed.body).unwrap();
            let mut entries: Vec<&str> = body["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry[field].as_str().unwrap())
                .collect();
            entries.sort_unstable();
            assert_eq!(entries, names, "{reader} {tail}: {body}");
            listings.push((reader, tail, listed));
        }
    }
    let missing = read(
        &http,
        &shared("files/main/models/absent.glb"),
        &readers[0].1,
        &[],
    )
    .await;
    assert_eq!(missing.status, reqwest::StatusCode::NOT_FOUND);
    assert!(missing.location.is_none());
    let denied = http
        .get(shared(&file))
        .bearer_auth(ledger.bearers.last())
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert!(!denied.headers().contains_key("content-location"));

    // Every reader got the same answer at the same URL, whichever profile admitted them.
    for (reader, one) in &files[1..] {
        assert_eq!(*one, files[0].1, "{reader}");
    }
    for (at, (reader, tail, listed)) in listings.iter().enumerate() {
        assert_eq!(*listed, listings[at % 3].2, "{reader} {tail}");
    }
    // The member's own token and Ledger's exchange read Lore as the member; the admin
    // reads as the admin.
    assert!(!subjects[0].is_empty());
    assert_eq!(subjects[0], subjects[2]);
    assert_ne!(subjects[0], subjects[1]);

    // Every Lore route admits the same bearers. Each profile's own token and a server's
    // exchanged token pass its authentication. No bearer, a token the Hub signed for another
    // audience (the one Ledger was forwarded) and a profile's token with a forged signature
    // are refused. An admitted request gets the route's own answer, which this fake Lore
    // does not serve for every route, and a body the route refuses spares the writes; it is
    // never authentication's refusal.
    let forwarded = ledger.bearers.last();
    let mut forged = readers[0].1.clone().into_bytes();
    let signature = forged.iter().rposition(|byte| *byte == b'.').unwrap() + 1;
    forged[signature] = if forged[signature] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let forged = String::from_utf8(forged).unwrap();
    let pinned = revision();
    let routes = [
        (Method::GET, "/lore/repositories".to_owned()),
        (Method::POST, "/lore/repositories".to_owned()),
        (
            Method::GET,
            format!("/lore/repositories/{REPOSITORY}/{file}"),
        ),
        (
            Method::GET,
            format!("/lore/repositories/{REPOSITORY}/files/main/"),
        ),
        (
            Method::GET,
            format!("/lore/repositories/{REPOSITORY}/files/main"),
        ),
        (
            Method::GET,
            format!("/lore/repositories/{REPOSITORY}/files/@{pinned}/{MODEL_PATH}"),
        ),
        (
            Method::GET,
            format!("/lore/repositories/{REPOSITORY}/tree/main"),
        ),
        (
            Method::GET,
            format!("/lore/repositories/{REPOSITORY}/links/{pinned}/{MODEL_PATH}"),
        ),
        (
            Method::GET,
            format!("/lore/repositories/{REPOSITORY}/branches"),
        ),
        (
            Method::GET,
            format!("/lore/repositories/{REPOSITORY}/history/main"),
        ),
        (
            Method::GET,
            format!("/lore/repositories/{REPOSITORY}/changes/{pinned}"),
        ),
        (
            Method::GET,
            format!("/lore/repositories/{REPOSITORY}/access"),
        ),
        (
            Method::PUT,
            format!("/lore/repositories/{REPOSITORY}/access"),
        ),
        (Method::GET, "/lore/groups".to_owned()),
        (Method::POST, "/lore/groups".to_owned()),
        (Method::PUT, "/lore/groups/crew/members".to_owned()),
        (Method::DELETE, "/lore/groups/crew".to_owned()),
    ];
    for (method, path) in &routes {
        let url = format!("{}{path}", hub.base);
        let mut admitted = Vec::new();
        for (reader, token) in &readers {
            let (status, challenge) = answer(&http, method, &url, Some(token)).await;
            assert_ne!(
                status,
                reqwest::StatusCode::UNAUTHORIZED,
                "{reader}: {method} {path}"
            );
            assert_eq!(challenge, None, "{reader}: {method} {path}");
            admitted.push(status);
        }
        // The member through their profile and through Ledger's exchange is one person
        // admitted twice, and gets one answer.
        assert_eq!(admitted[0], admitted[2], "{method} {path}: {admitted:?}");
        for (refused, token) in [
            ("no bearer", None),
            ("another audience", Some(forwarded.as_str())),
            ("a forged signature", Some(forged.as_str())),
        ] {
            let (status, challenge) = answer(&http, method, &url, token).await;
            assert_eq!(
                status,
                reqwest::StatusCode::UNAUTHORIZED,
                "{refused}: {method} {path}"
            );
            assert!(
                challenge
                    .as_deref()
                    .is_some_and(|value| value.starts_with("Bearer")),
                "{refused}: {method} {path}: {challenge:?}"
            );
        }
    }
}

/// The status of `method` on `url` with `token` as the bearer, if any, and its challenge. A
/// write carries an empty object, which no Lore route accepts.
async fn answer(
    http: &reqwest::Client,
    method: &Method,
    url: &str,
    token: Option<&str>,
) -> (reqwest::StatusCode, Option<String>) {
    let mut request = http.request(method.clone(), url);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if *method == Method::POST || *method == Method::PUT {
        request = request.json(&json!({}));
    }
    let response = request.send().await.unwrap();
    let challenge = response
        .headers()
        .get("www-authenticate")
        .map(|value| value.to_str().unwrap().to_owned());
    (response.status(), challenge)
}
