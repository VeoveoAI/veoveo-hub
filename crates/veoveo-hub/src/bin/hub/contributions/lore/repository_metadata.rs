//! Read only the documented native metadata v1 array, not source or CAS fragments.
//! Layout: Lore docs/explanation/system-design.md §11.2 and
//! lore-revision/src/metadata.rs + interface.rs at the workspace's stock pin.
use anyhow::{Context, Result, ensure};
use lore_proto::lore::model::v1::{Address, Repository};

use super::files::content_address;

pub(super) const MAX_BYTES: usize = 1024 * 1024;
pub(super) const CONCURRENT_READS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TextPredicate {
    pub key: String,
    pub text: String,
}

/// Lore's zero hash names no blob; a missing or malformed hash is not absence.
pub(super) fn absent_pointer(hash: &[u8]) -> Result<bool> {
    ensure!(hash.len() == 32, "invalid native metadata pointer");
    Ok(hash.iter().all(|byte| *byte == 0))
}

pub(super) async fn matches(
    http: &reqwest::Client,
    endpoint: Option<&url::Url>,
    repository: &Repository,
    filter: &TextPredicate,
    token: &str,
) -> Result<bool> {
    if absent_pointer(&repository.metadata)? {
        return Ok(false);
    }
    let address = content_address(&Address {
        hash: repository.metadata.clone(),
        context: vec![0; 16].into(),
    });
    let mut url = endpoint
        .cloned()
        .context("native metadata content endpoint is unavailable")?;
    url.set_path(&format!(
        "/v1/repository/{}/content/{address}",
        hex::encode(&repository.id)
    ));
    let mut response = http
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .context("native metadata content transport failed")?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "native metadata content HTTP status {}",
        response.status().as_u16()
    );
    let length = response
        .content_length()
        .context("native metadata content length is unavailable")?;
    ensure!(
        length <= MAX_BYTES as u64,
        "native metadata exceeds size bound"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("native metadata body read failed")?
    {
        ensure!(
            chunk.len() <= MAX_BYTES - bytes.len(),
            "native metadata exceeds size bound"
        );
        bytes.extend_from_slice(&chunk);
    }
    ensure!(
        length == bytes.len() as u64,
        "native metadata body is incomplete"
    );
    text_matches(&bytes, filter)
}

/// Stored tags differ from the proto presentation tags (notably Boolean/Binary).
/// Validate the entire array even after finding the key: a malformed tail fails.
fn text_matches(bytes: &[u8], filter: &TextPredicate) -> Result<bool> {
    ensure!(
        bytes.len() <= MAX_BYTES,
        "native metadata exceeds size bound"
    );
    ensure!(bytes.len() >= 8, "native metadata header is incomplete");
    let word = |at| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("checked word"));
    ensure!(
        word(0) == 0x6d657461 && word(4) == 1,
        "unsupported native metadata format"
    );
    let mut at = 8;
    let mut matched = false;
    let mut found = false;
    while at < bytes.len() {
        ensure!(
            bytes.len() - at >= 12,
            "native metadata entry is incomplete"
        );
        let key_len = word(at) as usize;
        let value_len = word(at + 4) as usize;
        let kind = word(at + 8);
        at += 12;
        ensure!(
            key_len <= bytes.len() - at,
            "native metadata key is incomplete"
        );
        let key = &bytes[at..at + key_len];
        at += key_len;
        ensure!(
            value_len <= bytes.len() - at,
            "native metadata value is incomplete"
        );
        let value = &bytes[at..at + value_len];
        at += value_len;
        if key == filter.key.as_bytes() && !found {
            found = true;
            match kind {
                6 => {
                    let text =
                        std::str::from_utf8(value).context("invalid native text metadata")?;
                    matched = text == filter.text;
                }
                1..=5 | 255 => {}
                _ => anyhow::bail!("unsupported queried native metadata type"),
            }
        }
    }
    Ok(matched)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter() -> TextPredicate {
        TextPredicate {
            key: "app.project".into(),
            text: "true".into(),
        }
    }
    fn blob(entries: &[(&[u8], u32, &[u8])]) -> Vec<u8> {
        let mut bytes = [0x6d657461u32.to_le_bytes(), 1u32.to_le_bytes()].concat();
        for (key, kind, value) in entries {
            bytes.extend_from_slice(&(key.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&(value.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&kind.to_le_bytes());
            bytes.extend_from_slice(key);
            bytes.extend_from_slice(value);
        }
        bytes
    }

    #[test]
    fn exact_native_text_does_not_coerce_boolean_binary_case_or_missing_values() {
        let filter = filter();
        for (kind, value, expected) in [
            (6, b"true".as_slice(), true),
            (6, b"TRUE", false),
            (2, &[1], false),
            (255, b"true", false),
        ] {
            assert_eq!(
                text_matches(&blob(&[(b"app.project", kind, value)]), &filter).unwrap(),
                expected
            );
        }
        assert!(!text_matches(&blob(&[]), &filter).unwrap());
        assert!(!text_matches(&blob(&[(b"other", 6, b"true")]), &filter).unwrap());
        assert!(absent_pointer(&[0; 32]).unwrap());
        assert!(!absent_pointer(&[1; 32]).unwrap());
        assert!(absent_pointer(&[]).is_err());
    }

    #[test]
    fn complete_structure_is_required_even_after_match() {
        let original = blob(&[
            (b"app.project", 6, b"true"),
            (b"tail", 5, &17u64.to_le_bytes()),
        ]);
        assert!(text_matches(&original, &filter()).unwrap());
        for length in 0..original.len() {
            // Ending at the first entry is a valid different blob; all incomplete
            // header/entry/tail slices must be refused by the structural reader.
            if length != blob(&[(b"app.project", 6, b"true")]).len() && length != 8 {
                assert!(
                    text_matches(&original[..length], &filter()).is_err(),
                    "length {length}"
                );
            }
        }
        // Native check_buffer checks structure everywhere; get_typed only
        // interprets the first requested key, including for duplicate keys.
        for tail in [
            (b"tail".as_slice(), 99, b"".as_slice()),
            (b"tail", 6, &[255]),
            (b"tail", 2, b"true"),
            (b"app.project", 6, b"false"),
        ] {
            assert!(text_matches(&blob(&[(b"app.project", 6, b"true"), tail]), &filter()).unwrap());
        }
        assert!(text_matches(&blob(&[(b"app.project", 99, b"")]), &filter()).is_err());
        assert!(text_matches(&blob(&[(b"app.project", 6, &[255])]), &filter()).is_err());
        let mut unsupported = original.clone();
        unsupported[4] = 2;
        assert!(text_matches(&unsupported, &filter()).is_err());
        assert!(text_matches(&vec![0; MAX_BYTES + 1], &filter()).is_err());
        let large = blob(&[
            (b"app.project", 6, b"true"),
            (b"opaque", 255, &vec![9; 300_000]),
        ]);
        assert!(text_matches(&large, &filter()).unwrap());
    }

    #[tokio::test]
    async fn authenticated_content_reads_are_exact_bounded_complete_and_never_redirected() {
        use axum::{
            body::Body,
            extract::Request,
            http::{Response, StatusCode},
            routing::get,
        };
        use std::sync::{Arc, Mutex};
        let requests = Arc::new(Mutex::new(Vec::new()));
        let observed = requests.clone();
        let route = axum::Router::new().route(
            "/{*path}",
            get(move |request: Request| {
                let observed = observed.clone();
                async move {
                    assert_eq!(
                        request.headers()["authorization"],
                        "Bearer fixture-repository-token"
                    );
                    observed
                        .lock()
                        .unwrap()
                        .push(request.uri().path().to_owned());
                    let address = request.uri().path().rsplit('/').next().unwrap();
                    let mut response = Response::builder();
                    if address.starts_with("02") {
                        response = response
                            .status(StatusCode::FOUND)
                            .header("location", "/must-not-follow");
                        return response.body(Body::empty()).unwrap();
                    }
                    if address.starts_with("03") {
                        return response
                            .status(StatusCode::FORBIDDEN)
                            .body(Body::from("private fixture diagnostic"))
                            .unwrap();
                    }
                    if address.starts_with("04") {
                        return response
                            .header("content-length", MAX_BYTES + 1)
                            .body(Body::empty())
                            .unwrap();
                    }
                    if address.starts_with("05") {
                        // No Content-Length: a stream is not an empty metadata value.
                        let stream =
                            futures::stream::iter([Ok::<_, std::io::Error>("synthetic chunk")]);
                        return response.body(Body::from_stream(stream)).unwrap();
                    }
                    let bytes = if address.starts_with("06") {
                        blob(&[
                            (b"app.project", 6, b"true"),
                            (b"opaque", 255, &vec![0; 300_000]),
                        ])
                    } else {
                        blob(&[(b"app.project", 6, b"true")])
                    };
                    let length = bytes.len() + usize::from(address.starts_with("07"));
                    response
                        .header("content-length", length)
                        .body(Body::from(bytes))
                        .unwrap()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let endpoint =
            url::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, route).await.unwrap() });
        let http = super::super::files::client().unwrap();
        let repository = |byte| Repository {
            id: vec![7; 16].into(),
            metadata: vec![byte; 32].into(),
            ..Default::default()
        };
        for byte in [1, 6] {
            assert!(
                matches(
                    &http,
                    Some(&endpoint),
                    &repository(byte),
                    &filter(),
                    "fixture-repository-token"
                )
                .await
                .unwrap()
            );
        }
        let count = requests.lock().unwrap().len();
        assert!(
            !matches(&http, None, &repository(0), &filter(), "not-used")
                .await
                .unwrap()
        );
        assert_eq!(requests.lock().unwrap().len(), count);
        for byte in [2, 3, 4, 5, 7] {
            let error = matches(
                &http,
                Some(&endpoint),
                &repository(byte),
                &filter(),
                "fixture-repository-token",
            )
            .await
            .unwrap_err();
            assert!(!error.to_string().contains("private fixture diagnostic"));
        }
        let requests = requests.lock().unwrap();
        assert_eq!(
            requests.len(),
            7,
            "redirect must not send a second authenticated request"
        );
        assert!(requests.iter().all(|path| {
            path.starts_with(&format!("/v1/repository/{}/content/", hex::encode([7; 16])))
                && path.ends_with(&format!("-{}", hex::encode([0; 16])))
        }));
        server.abort();
    }

    /// Builder supplies a public-safe synthetic blob written by the stock native
    /// CLI, with app.project explicitly typed String true; its native keyed read
    /// and immutable address are retained alongside the fixture evidence.
    #[test]
    #[ignore = "requires an explicit stock-written fixture and native read receipt"]
    fn stock_written_metadata_fixture() {
        let path = std::env::var("VEOVEO_NATIVE_METADATA_FIXTURE").unwrap();
        let bytes = std::fs::read(path).unwrap();
        assert!(text_matches(&bytes, &filter()).unwrap());
    }
}
