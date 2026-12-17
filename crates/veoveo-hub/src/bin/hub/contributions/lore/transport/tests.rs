use super::*;
use futures::{SinkExt, StreamExt};
use rustls::{
    ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message as ClientMessage, client::IntoClientRequest},
};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

#[test]
fn discovery_is_not_cacheable_and_upgrade_requires_the_exact_target() {
    let discovery = |endpoint: &str, issuer: &str| Discovery {
        endpoint: url::Url::parse(endpoint).unwrap(),
        issuer: issuer.into(),
    };
    let host = "grpcs://lore.example.test:41337";
    let issuer = "https://hub.example.test/oauth";
    let target = discovery(host, issuer);
    let tag = target.tag().unwrap();
    assert_eq!(tag, discovery(host, issuer).tag().unwrap());
    assert_ne!(
        tag,
        discovery(host, "https://other.example.test/oauth")
            .tag()
            .unwrap()
    );
    let changed = discovery("grpcs://lore.example.test:44443", issuer)
        .tag()
        .unwrap();
    assert_ne!(tag, changed);
    let response = target.response(tag.clone());
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::ETAG], tag);

    let mut request = HeaderMap::new();
    assert_eq!(
        require_target(&request, &tag)
            .unwrap_err()
            .into_response()
            .status(),
        StatusCode::PRECONDITION_REQUIRED
    );
    request.insert(header::IF_MATCH, changed);
    assert_eq!(
        require_target(&request, &tag)
            .unwrap_err()
            .into_response()
            .status(),
        StatusCode::PRECONDITION_FAILED
    );
    request.insert(header::IF_MATCH, tag.clone());
    assert!(require_target(&request, &tag).is_ok());
    request.append(header::IF_MATCH, tag.clone());
    assert!(require_target(&request, &tag).is_err());
}

#[test]
fn transport_requires_a_direct_person_and_refuses_browser_and_target_arguments() {
    let uri = Uri::from_static("/lore/transport");
    let mut headers = HeaderMap::new();
    assert!(admit_request(&uri, &headers, true).is_ok());
    assert!(admit_request(&uri, &headers, false).is_err());
    headers.insert(header::COOKIE, HeaderValue::from_static("fixture=session"));
    assert!(admit_request(&uri, &headers, true).is_err());
    headers.clear();
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://browser.example.test"),
    );
    assert!(admit_request(&uri, &headers, true).is_err());
    headers.clear();
    let with_query = Uri::from_static("/lore/transport?host=untrusted.example.test");
    assert!(admit_request(&with_query, &headers, true).is_err());
}

#[test]
fn limits_are_per_person_and_released_on_drop() {
    let limits = Limits::new();
    let alice = PrincipalId::parse("https://example.test#alice").unwrap();
    let bob = PrincipalId::parse("https://example.test#bob").unwrap();
    let held: Vec<_> = (0..MAX_PERSON_CONNECTIONS)
        .map(|_| limits.acquire(&alice).unwrap())
        .collect();
    assert!(limits.acquire(&alice).is_none());
    assert!(limits.acquire(&bob).is_some());
    drop(held);
    assert!(limits.acquire(&alice).is_some());
}

#[tokio::test]
async fn websocket_bridges_split_binary_preface_and_disconnects_the_native_stream() {
    timeout(TEST_TIMEOUT, async {
        let (url, mut peer, shutdown, task) = websocket_fixture(TEST_TIMEOUT).await;
        let (mut client, response) = connect_async(client_request(&url, true)).await.unwrap();
        assert_eq!(response.headers()[header::SEC_WEBSOCKET_PROTOCOL], PROTOCOL);
        client
            .send(ClientMessage::Binary(Bytes::from_static(&H2_PREFACE[..3])))
            .await
            .unwrap();
        client
            .send(ClientMessage::Binary(Bytes::from_static(&H2_PREFACE[3..])))
            .await
            .unwrap();
        let mut prefix = [0; H2_PREFACE.len()];
        peer.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, H2_PREFACE);
        peer.write_all(b"native fixture").await.unwrap();
        assert_eq!(
            client.next().await.unwrap().unwrap(),
            ClientMessage::Binary(Bytes::from_static(b"native fixture"))
        );
        shutdown.cancel();
        assert_eq!(peer.read(&mut prefix).await.unwrap(), 0);
        task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mismatched_protocol_and_oversized_messages_do_not_reach_the_native_stream() {
    timeout(TEST_TIMEOUT, async {
        let (url, mut peer, _, task) = websocket_fixture(TEST_TIMEOUT).await;
        assert!(connect_async(client_request(&url, false)).await.is_err());
        let (mut client, _) = connect_async(client_request(&url, true)).await.unwrap();
        let oversized = vec![0; MESSAGE_SIZE + 1];
        let _ = client.send(ClientMessage::Binary(oversized.into())).await;
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
        task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn native_stream_closes_on_client_disconnect_or_expired_lifetime() {
    timeout(TEST_TIMEOUT, async {
        for (lifetime, disconnect) in [(TEST_TIMEOUT, true), (Duration::from_millis(100), false)] {
            let (url, mut peer, _, task) = websocket_fixture(lifetime).await;
            let (mut client, _) = connect_async(client_request(&url, true)).await.unwrap();
            if disconnect {
                client.close(None).await.unwrap();
            } else {
                assert!(!matches!(
                    client.next().await,
                    Some(Ok(ClientMessage::Binary(_)))
                ));
            }
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            task.abort();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_or_incomplete_prefaces_are_not_forwarded() {
    let mut forwarded = Vec::new();
    let mut matched = 0;
    write_h2(&mut forwarded, &mut matched, b"PRI ")
        .await
        .unwrap();
    assert!(forwarded.is_empty());
    assert!(
        write_h2(&mut forwarded, &mut matched, b"GET / HTTP/1.1")
            .await
            .is_err()
    );
    assert!(forwarded.is_empty());
}

async fn websocket_fixture(
    lifetime: Duration,
) -> (
    String,
    tokio::io::DuplexStream,
    CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let (upstream, peer) = tokio::io::duplex(MESSAGE_SIZE);
    let upstream = Arc::new(Mutex::new(Some(upstream)));
    let shutdown = CancellationToken::new();
    let closing = shutdown.clone();
    let app = Router::new().route(
        "/lore/transport",
        get(move |ws: WebSocketUpgrade| async move {
            let Some(ws) = bounded_upgrade(ws) else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            let stream = upstream.lock().take().unwrap();
            ws.on_upgrade(move |socket| forward(socket, stream, Instant::now() + lifetime, closing))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/lore/transport", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, peer, shutdown, task)
}

fn client_request(
    url: &str,
    protocol: bool,
) -> tokio_tungstenite::tungstenite::handshake::client::Request {
    let mut request = url.into_client_request().unwrap();
    if protocol {
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(PROTOCOL),
        );
    }
    request
}

#[tokio::test]
async fn native_tls_verifies_the_name_and_requires_http2_alpn() {
    timeout(TEST_TIMEOUT, async {
        for (name, alpn, expectation) in [
            ("lore.example.test", b"h2".as_slice(), true),
            ("other.example.test", b"h2".as_slice(), false),
            ("lore.example.test", b"http/1.1".as_slice(), false),
        ] {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
            let certificate = rcgen::CertificateParams::new(vec!["lore.example.test".into()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(certificate.der().clone()).unwrap();
            let tls = tls_with_roots(roots).unwrap();
            let mut server =
                ServerConfig::builder_with_provider(Arc::new(veoveo_hub_sdk::tls::provider()))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(
                        vec![certificate.der().clone()],
                        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                    )
                    .unwrap();
            server.alpn_protocols = vec![alpn.to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(server));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let serving = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                acceptor.accept(socket).await
            });
            let client = TcpStream::connect(address).await.unwrap();
            assert_eq!(
                h2_connection(&tls, ServerName::try_from(name.to_owned()).unwrap(), client)
                    .await
                    .is_ok(),
                expectation
            );
            let _ = serving.await.unwrap();
        }
    })
    .await
    .unwrap();
}
