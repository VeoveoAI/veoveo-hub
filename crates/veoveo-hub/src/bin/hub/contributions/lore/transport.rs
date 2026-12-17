//! A bounded, authenticated byte stream to the one admitted native Lore deployment.
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Weak},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{
        OriginalUri, State, WebSocketUpgrade,
        ws::{Message, WebSocket, rejection::WebSocketUpgradeRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::get,
};
use chrono::Utc;
use futures::{SinkExt as _, StreamExt as _};
use parking_lot::Mutex;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    net::TcpStream,
    sync::{OnceCell, OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout},
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_util::sync::CancellationToken;
use veoveo_hub::{
    AuthenticatedSubject, HubCatalogHandle, http::ProfileAuthState, problem::Problem,
};
use veoveo_hub_sdk::PrincipalKind;
use veoveo_types::PrincipalId;

use super::{Deployment, Lore};

const PROTOCOL: &str = "lore-grpc";
const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MESSAGE_SIZE: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 128;
const MAX_PERSON_CONNECTIONS: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_LIFETIME: Duration = Duration::from_secs(30 * 60);

#[derive(Clone)]
struct Transport {
    catalog: HubCatalogHandle,
    tls: Arc<OnceCell<TlsConnector>>,
    limits: Arc<Limits>,
    shutdown: CancellationToken,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Discovery {
    endpoint: url::Url,
    issuer: String,
}

impl Discovery {
    fn tag(&self) -> Result<HeaderValue> {
        let digest = Sha256::digest(serde_json::to_vec(self)?);
        Ok(HeaderValue::from_str(&format!(
            "\"{}\"",
            hex::encode(digest)
        ))?)
    }

    fn response(self, tag: HeaderValue) -> Response {
        (
            [
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                (header::ETAG, tag),
            ],
            Json(self),
        )
            .into_response()
    }
}

struct Limits {
    total: Arc<Semaphore>,
    people: Mutex<HashMap<PrincipalId, Weak<Semaphore>>>,
}

impl Limits {
    fn new() -> Self {
        Self {
            total: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            people: Mutex::new(HashMap::new()),
        }
    }

    fn acquire(
        &self,
        person: &PrincipalId,
    ) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let total = self.total.clone().try_acquire_owned().ok()?;
        let mut people = self.people.lock();
        people.retain(|_, limit| limit.strong_count() != 0);
        let limit = people.entry(person.clone()).or_default();
        let person = limit.upgrade().unwrap_or_else(|| {
            let semaphore = Arc::new(Semaphore::new(MAX_PERSON_CONNECTIONS));
            *limit = Arc::downgrade(&semaphore);
            semaphore
        });
        Some((total, person.try_acquire_owned().ok()?))
    }
}

pub(crate) fn router(
    catalog: HubCatalogHandle,
    auth: ProfileAuthState,
    shutdown: CancellationToken,
) -> Router {
    Router::new()
        .route("/lore/transport", get(open))
        .with_state(Transport {
            catalog,
            tls: Arc::default(),
            limits: Arc::new(Limits::new()),
            shutdown,
        })
        .layer(axum::middleware::from_fn_with_state(
            auth,
            veoveo_hub::http::authenticate_audience,
        ))
}

async fn open(
    State(state): State<Transport>,
    Extension(subject): Extension<AuthenticatedSubject>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, Problem> {
    admit_request(
        &uri,
        &headers,
        subject.principal.kind == PrincipalKind::User
            && subject.principal.tenant.is_some()
            && subject.delegation.is_none(),
    )?;

    let catalog = state.catalog.current();
    let section = Lore::of(&catalog).map_err(|_| unavailable())?;
    let deployment = section.sole_deployment().map_err(|_| unavailable())?;
    let issuer = catalog
        .authorization_server(&deployment.authorization_server)
        .ok_or_else(unavailable)?;
    let discovery = Discovery {
        endpoint: deployment.endpoint.clone(),
        issuer: issuer.issuer.to_string(),
    };
    let tag = discovery.tag().map_err(|_| unavailable())?;
    if !headers.contains_key(header::UPGRADE) && !headers.contains_key(header::SEC_WEBSOCKET_KEY) {
        return Ok(discovery.response(tag));
    }
    require_target(&headers, &tag)?;

    let ws = upgrade.map_err(|_| {
        Problem::new(
            StatusCode::BAD_REQUEST,
            "lore-transport-upgrade",
            "Open an HTTP WebSocket for native Lore",
        )
    })?;
    let ws = bounded_upgrade(ws).ok_or_else(|| {
        Problem::new(
            StatusCode::BAD_REQUEST,
            "lore-transport-protocol",
            "Select the lore-grpc WebSocket subprotocol",
        )
    })?;

    let lifetime = (subject.access_token.expires_at - Utc::now())
        .to_std()
        .unwrap_or_default()
        .min(MAX_LIFETIME);
    let deadline = Instant::now() + lifetime;
    let permits = state.limits.acquire(&subject.principal.id).ok_or_else(|| {
        Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "lore-transport-limit",
            "Too many native Lore connections are open",
        )
    })?;
    let stream = tokio::select! {
        _ = state.shutdown.cancelled() => return Err(unavailable()),
        connected = timeout(CONNECT_TIMEOUT.min(lifetime), connect(&state.tls, deployment)) => {
            connected.map_err(|_| unavailable())?.map_err(|error| {
                tracing::warn!(stage = %error, "native Lore transport could not connect");
                unavailable()
            })?
        }
    };

    Ok(ws.on_upgrade(move |websocket| async move {
        let _permits = permits;
        forward(websocket, stream, deadline, state.shutdown).await;
    }))
}

fn bounded_upgrade(ws: WebSocketUpgrade) -> Option<WebSocketUpgrade> {
    let ws = ws
        .protocols([PROTOCOL])
        .read_buffer_size(MESSAGE_SIZE)
        .write_buffer_size(0)
        .max_write_buffer_size(2 * MESSAGE_SIZE)
        .max_frame_size(MESSAGE_SIZE)
        .max_message_size(MESSAGE_SIZE);
    ws.selected_protocol().is_some().then_some(ws)
}

fn require_target(headers: &HeaderMap, tag: &HeaderValue) -> Result<(), Problem> {
    let mut matches = headers.get_all(header::IF_MATCH).iter();
    let Some(offered) = matches.next() else {
        return Err(Problem::new(
            StatusCode::PRECONDITION_REQUIRED,
            "lore-transport-target-required",
            "Discover this Hub's native Lore target before opening a transport",
        ));
    };
    if offered != tag || matches.next().is_some() {
        return Err(Problem::new(
            StatusCode::PRECONDITION_FAILED,
            "lore-transport-target-changed",
            "Discover this Hub's native Lore target again before opening a transport",
        ));
    }
    Ok(())
}

fn admit_request(uri: &Uri, headers: &HeaderMap, personal: bool) -> Result<(), Problem> {
    if !personal || headers.contains_key(header::ORIGIN) || headers.contains_key(header::COOKIE) {
        return Err(Problem::new(
            StatusCode::FORBIDDEN,
            "lore-transport-forbidden",
            "Native Lore transport requires a direct person's Hub bearer",
        ));
    }
    if uri.query().is_some() {
        return Err(Problem::new(
            StatusCode::BAD_REQUEST,
            "lore-transport-query",
            "Native Lore transport takes no query parameters",
        ));
    }
    Ok(())
}

fn unavailable() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "lore-transport-unavailable",
        "The installation's native Lore transport is unavailable",
    )
}

async fn connect(
    tls: &OnceCell<TlsConnector>,
    deployment: &Deployment,
) -> Result<TlsStream<TcpStream>> {
    let tls = tls
        .get_or_try_init(|| async { tokio::task::spawn_blocking(native_tls).await? })
        .await?;
    let host = deployment.recipient()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let name = ServerName::try_from(host.to_owned()).context("native recipient has no TLS name")?;
    let socket = TcpStream::connect((host, deployment.endpoint.port().unwrap_or(443)))
        .await
        .context("native TCP connection failed")?;
    socket
        .set_nodelay(true)
        .context("configure native TCP connection")?;
    h2_connection(tls, name, socket).await
}

fn native_tls() -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    ensure!(!roots.is_empty(), "no native trust roots are available");
    tls_with_roots(roots)
}

fn tls_with_roots(roots: RootCertStore) -> Result<TlsConnector> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(veoveo_hub_sdk::tls::provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".into()];
    Ok(TlsConnector::from(Arc::new(config)))
}

async fn h2_connection(
    tls: &TlsConnector,
    name: ServerName<'static>,
    socket: TcpStream,
) -> Result<TlsStream<TcpStream>> {
    let stream = tls
        .connect(name, socket)
        .await
        .context("native TLS verification failed")?;
    ensure!(
        stream.get_ref().1.alpn_protocol() == Some(b"h2"),
        "native endpoint did not negotiate h2"
    );
    Ok(stream)
}

async fn forward(
    websocket: WebSocket,
    upstream: impl AsyncRead + AsyncWrite + Unpin,
    deadline: Instant,
    shutdown: CancellationToken,
) {
    let (mut send, mut receive) = websocket.split();
    let (mut read, mut write) = tokio::io::split(upstream);
    let upload = async {
        let mut prefix = 0;
        while let Some(Ok(message)) = receive.next().await {
            match message {
                Message::Binary(bytes) => {
                    if !matches!(
                        timeout(WRITE_TIMEOUT, write_h2(&mut write, &mut prefix, &bytes)).await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Text(_) | Message::Close(_) => break,
            }
        }
    };
    let download = async {
        let mut buffer = vec![0; MESSAGE_SIZE];
        while let Ok(size) = read.read(&mut buffer).await {
            if size == 0
                || !matches!(
                    timeout(
                        WRITE_TIMEOUT,
                        send.send(Message::Binary(Bytes::copy_from_slice(&buffer[..size])))
                    )
                    .await,
                    Ok(Ok(()))
                )
            {
                break;
            }
        }
    };
    tokio::select! {
        _ = shutdown.cancelled() => {}
        _ = tokio::time::sleep_until(deadline) => {}
        _ = upload => {}
        _ = download => {}
    }
}

async fn write_h2(
    write: &mut (impl AsyncWrite + Unpin),
    matched: &mut usize,
    bytes: &[u8],
) -> io::Result<()> {
    let mut payload = bytes;
    if *matched < H2_PREFACE.len() {
        let take = (H2_PREFACE.len() - *matched).min(payload.len());
        if payload[..take] != H2_PREFACE[*matched..*matched + take] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing HTTP/2 preface",
            ));
        }
        *matched += take;
        if *matched < H2_PREFACE.len() {
            return Ok(());
        }
        write.write_all(H2_PREFACE).await?;
        payload = &payload[take..];
    }
    write.write_all(payload).await?;
    write.flush().await
}

#[cfg(test)]
mod tests;
