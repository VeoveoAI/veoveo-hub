//! MCP requests the Apps host sends for the person to the Hub's own profile endpoint, in
//! process, so authentication, selection, policy, routing and audit apply unchanged.
use axum::{
    Router,
    body::Body,
    http::{HeaderValue, Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;
use veoveo_hub_sdk::{HubProfileId, apps::host_extension_capability};

use super::admission::AppCaller;
use veoveo_hub_sdk::hub::{HUB_META_KEY, HubDiscovery, HubMeta};

/// Read the same MCP result metadata for the host, bridge and Catalog.
pub(super) fn coverage(meta: Option<&Value>) -> Result<HubDiscovery, serde_json::Error> {
    match meta.and_then(|m| m.get(HUB_META_KEY)) {
        Some(meta) => serde_json::from_value::<HubMeta>(meta.clone()).map(|m| m.discovery),
        None => Ok(HubDiscovery::default()),
    }
}

/// The MCP protocol version the Hub serves.
const PROTOCOL_VERSION: &str = "2026-07-28";
const PROTOCOL_VERSION_META: &str = "io.modelcontextprotocol/protocolVersion";
const CLIENT_INFO_META: &str = "io.modelcontextprotocol/clientInfo";
const CLIENT_CAPABILITIES_META: &str = "io.modelcontextprotocol/clientCapabilities";
/// The client the Apps host names in every request.
pub(super) const CLIENT_NAME: &str = "veoveo-hub-apps";
/// The most list pages the host reads to find an App or a tool.
const MAX_PAGES: usize = 100;

/// What the Hub's MCP endpoint answered.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Answer {
    /// The JSON-RPC result.
    Result(Value),
    /// The JSON-RPC error object.
    Error(Value),
}

/// Why a request has no answer.
#[derive(Debug, thiserror::Error)]
pub(super) enum Failure {
    /// The person's credential no longer authenticates.
    #[error("the browser session no longer authenticates")]
    Unauthenticated,
    #[error("the Hub's MCP endpoint did not answer: {0}")]
    Unavailable(String),
}

/// What the Hub's MCP endpoint answered a listen.
pub(super) enum Listened {
    /// It refused the listen, or ended it at once.
    Answer(Answer),
    /// The listen's open event stream.
    Stream(Body),
}

/// The person's MCP client of one profile, with a bearer that never leaves the process.
#[derive(Clone)]
pub(super) struct PersonMcp {
    pub(super) router: Router,
    pub(super) host: HeaderValue,
    pub(super) profile: HubProfileId,
    pub(super) bearer: HeaderValue,
    /// When the bearer expires.
    pub(super) expires_at: chrono::DateTime<chrono::Utc>,
    /// The browser request's correlation, which every record of the in-process request names.
    pub(super) observation: crate::request_observation::RequestObservation,
}

impl PersonMcp {
    /// Send one request and read its JSON-RPC answer. `caller` is the App a `tools/call`
    /// comes from.
    pub(super) async fn request(
        &self,
        method: &str,
        params: Map<String, Value>,
        caller: Option<AppCaller>,
    ) -> Result<Answer, Failure> {
        let response = self.send(&json!(1), method, params, caller, None).await?;
        answer(response).await
    }

    /// A private catalog request. Only the trusted host can construct the
    /// in-process narrowing extension; it is never part of MCP JSON.
    pub(super) async fn catalog_request(
        &self,
        method: &str,
        params: Map<String, Value>,
        scope: crate::mcp::catalog_view::CatalogRequest,
    ) -> Result<Answer, Failure> {
        // Keep the in-process Hub/RMCP dispatch off the browser host's
        // already deep stream/request future. Cancel with the browser request.
        let person = self.clone();
        let method = method.to_owned();
        let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let response = person
                .send(&json!(1), &method, params, None, Some(scope))
                .await?;
            answer(response).await
        }));
        task.await
            .map_err(|_| Failure::Unavailable("catalog request ended".into()))?
    }

    /// Send `subscriptions/listen` with the view's own request `id`, so every message of
    /// its stream names the view's request, and keep the stream the endpoint opens.
    pub(super) async fn listen(
        &self,
        id: &Value,
        params: Map<String, Value>,
    ) -> Result<Listened, Failure> {
        let response = self
            .send(id, "subscriptions/listen", params, None, None)
            .await?;
        let stream = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/event-stream"));
        if stream && response.status().is_success() {
            Ok(Listened::Stream(response.into_body()))
        } else {
            answer(response).await.map(Listened::Answer)
        }
    }

    /// Send one request with `id`. `meta` is the request's own `_meta`, whose protocol
    /// version and client information the host sets; its client capabilities stay, with
    /// the Apps and Tasks extensions declared, so a Task-based tool answers an App with
    /// its Task. The request stays in process, so no `Mcp-Param-*` header has a reader.
    async fn send(
        &self,
        id: &Value,
        method: &str,
        mut params: Map<String, Value>,
        caller: Option<AppCaller>,
        catalog: Option<crate::mcp::catalog_view::CatalogRequest>,
    ) -> Result<axum::response::Response, Failure> {
        let mut meta = match params.remove("_meta") {
            Some(Value::Object(meta)) => meta,
            _ => Map::new(),
        };
        let mut capabilities = match meta.remove(CLIENT_CAPABILITIES_META) {
            Some(Value::Object(capabilities)) => capabilities,
            _ => Map::new(),
        };
        let (extension, declaration) = host_extension_capability();
        let extensions = capabilities
            .entry("extensions")
            .or_insert_with(|| Value::Object(Map::new()));
        if !extensions.is_object() {
            *extensions = Value::Object(Map::new());
        }
        if let Value::Object(extensions) = extensions {
            extensions.insert(extension, Value::Object(declaration));
            extensions
                .entry(rmcp::model::TASKS_EXTENSION_ID)
                .or_insert_with(|| Value::Object(Map::new()));
        }
        meta.insert(PROTOCOL_VERSION_META.to_owned(), json!(PROTOCOL_VERSION));
        meta.insert(
            CLIENT_INFO_META.to_owned(),
            json!({"name": CLIENT_NAME, "version": env!("CARGO_PKG_VERSION")}),
        );
        meta.insert(
            CLIENT_CAPABILITIES_META.to_owned(),
            Value::Object(capabilities),
        );
        params.insert("_meta".to_owned(), Value::Object(meta));
        let params = Value::Object(params);
        let mut request = Request::post(format!("/mcp/{}", self.profile))
            .header(header::HOST, self.host.clone())
            .header(header::AUTHORIZATION, self.bearer.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", PROTOCOL_VERSION)
            .header("Mcp-Method", method);
        for (name, value) in standard_headers(method, &params) {
            request = request.header(name, value);
        }
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": id, "method": method, "params": params
        }))
        .map_err(|error| Failure::Unavailable(error.to_string()))?;
        let mut request = request
            .body(Body::from(body))
            .map_err(|error| Failure::Unavailable(error.to_string()))?;
        request.extensions_mut().insert(self.observation.clone());
        if let Some(caller) = caller {
            request.extensions_mut().insert(caller);
        }
        if let Some(catalog) = catalog {
            request.extensions_mut().insert(catalog);
        }
        let Ok(response) = self.router.clone().oneshot(request).await;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(Failure::Unauthenticated);
        }
        Ok(response)
    }

    /// Every item of a paged list, `resources/list` or `tools/list`, under `key`.
    pub(super) async fn list<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        key: &str,
    ) -> Result<(Vec<T>, HubDiscovery), Failure> {
        let mut items = Vec::new();
        let mut failures = HubDiscovery::default();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut params = Map::new();
            if let Some(cursor) = cursor.take() {
                params.insert("cursor".to_owned(), Value::String(cursor));
            }
            let mut page =
                match self.request(method, params, None).await? {
                    Answer::Result(Value::Object(page)) => {
                        failures.merge(coverage(page.get("_meta")).map_err(|_| {
                            Failure::Unavailable(format!("{method} invalid coverage"))
                        })?);
                        page
                    }
                    Answer::Result(_) => {
                        return Err(Failure::Unavailable(format!("{method} answered no page")));
                    }
                    Answer::Error(error) => {
                        return Err(Failure::Unavailable(format!("{method} failed: {error}")));
                    }
                };
            let listed = page
                .remove(key)
                .ok_or_else(|| Failure::Unavailable(format!("{method} missing {key}")))?;
            let listed: Vec<T> = serde_json::from_value(listed)
                .map_err(|error| Failure::Unavailable(format!("{method} page: {error}")))?;
            items.extend(listed);
            match page.remove("nextCursor") {
                Some(Value::String(next)) if !next.is_empty() => cursor = Some(next),
                None | Some(Value::Null) => return Ok((items, failures)),
                _ => return Err(Failure::Unavailable(format!("{method} invalid cursor"))),
            }
        }
        Err(Failure::Unavailable(format!(
            "{method} exceeds {MAX_PAGES} pages"
        )))
    }
}

/// The JSON-RPC answer of one response.
async fn answer(response: axum::response::Response) -> Result<Answer, Failure> {
    let status = response.status();
    let bytes = axum::body::to_bytes(
        response.into_body(),
        veoveo_hub_sdk::MAX_MCP_RESPONSE_BYTES + 64 * 1024,
    )
    .await
    .map_err(|error| Failure::Unavailable(error.to_string()))?;
    let mut message: Map<String, Value> = serde_json::from_slice(&bytes)
        .map_err(|_| Failure::Unavailable(format!("HTTP {status} without a JSON-RPC response")))?;
    if let Some(Value::Object(error)) = message.remove("error") {
        return Ok(Answer::Error(Value::Object(error)));
    }
    match message.remove("result") {
        Some(result) if status.is_success() => Ok(Answer::Result(result)),
        _ => Err(Failure::Unavailable(format!(
            "HTTP {status} without a JSON-RPC result"
        ))),
    }
}

/// The SEP-2243 headers of a request: `Mcp-Name` from the parameter its method names.
fn standard_headers(method: &str, params: &Value) -> Vec<(String, String)> {
    let name = match method {
        "tools/call" | "prompts/get" => Some("name"),
        "resources/read" => Some("uri"),
        "tasks/get" | "tasks/update" | "tasks/cancel" => Some("taskId"),
        _ => None,
    };
    name.and_then(|key| params.get(key))
        .and_then(Value::as_str)
        .map(|value| ("Mcp-Name".to_owned(), header_value(value)))
        .into_iter()
        .collect()
}

/// A header value as SEP-2243 carries it: as is, or Base64 inside `=?base64?…?=` when it
/// has controls, non-ASCII, edge whitespace, or the sentinel's own shape.
fn header_value(value: &str) -> String {
    let wrap = matches!(value.as_bytes().first(), Some(b' ' | b'\t'))
        || matches!(value.as_bytes().last(), Some(b' ' | b'\t'))
        || value.chars().any(|c| !(' '..='~').contains(&c))
        || (value.starts_with("=?base64?") && value.ends_with("?="));
    if wrap {
        format!("=?base64?{}?=", BASE64_STANDARD.encode(value))
    } else {
        value.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_travel_in_headers_as_sep_2243_spells_them() {
        assert_eq!(header_value("fixture__run"), "fixture__run");
        assert_eq!(
            header_value("ui://fixture/board.html"),
            "ui://fixture/board.html"
        );
        assert_eq!(header_value("é"), "=?base64?w6k=?=");
        assert_eq!(header_value(" x"), "=?base64?IHg=?=");
        assert_eq!(
            standard_headers(
                "tools/call",
                &json!({"name": "fixture__run", "arguments": {"n": 3}})
            ),
            [("Mcp-Name".to_owned(), "fixture__run".to_owned())]
        );
        assert_eq!(
            standard_headers("tasks/get", &json!({"taskId": "t-1"})),
            [("Mcp-Name".to_owned(), "t-1".to_owned())]
        );
        assert!(standard_headers("resources/list", &json!({})).is_empty());
    }
}
