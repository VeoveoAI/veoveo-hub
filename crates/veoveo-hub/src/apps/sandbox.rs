//! The Apps listener: a request whose `X-Forwarded-Host` lies under the content domain goes to
//! that token's origin, and one that names a server's app origin to that origin. Only the
//! configured sandbox authority serves the sandbox proxy.
use std::sync::Arc;

use axum::{
    Router,
    extract::{RawQuery, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use tower::ServiceExt as _;

use super::{
    csp::AppPolicy,
    origins::{AppOrigins, forwarded_host},
    pages,
    server_origin::ServerOrigins,
};
use crate::{content::ContentDomain, problem::Problem};

/// The sandbox proxy of the installation's Apps, and the servers' app origins beside it.
#[derive(Clone)]
pub struct SandboxProxy {
    origins: Arc<AppOrigins>,
    servers: Option<ServerOrigins>,
    content: Option<ContentDomain>,
}

impl SandboxProxy {
    pub fn new(
        origins: AppOrigins,
        servers: Option<ServerOrigins>,
        content: Option<ContentDomain>,
    ) -> Self {
        Self {
            origins: Arc::new(origins),
            servers,
            content,
        }
    }

    /// The Apps listener's routes: a token's origin or a server's app origin by
    /// `X-Forwarded-Host`, or `GET /` at the sandbox authority.
    pub fn router(self) -> Router {
        Router::new().fallback(dispatch).with_state(self)
    }
}

async fn dispatch(State(listener): State<SandboxProxy>, request: Request) -> Response {
    if let Some(content) = &listener.content
        && let Some(name) = content.claims(request.headers())
    {
        return content.serve(&name, request).await;
    }
    if let Some(servers) = &listener.servers
        && let Some(server) = servers.server(request.headers())
    {
        return servers.serve(server, request).await;
    }
    if !forwarded_host(request.headers())
        .is_some_and(|host| listener.origins.is_sandbox_authority(host))
    {
        return Problem::not_found().into_response();
    }
    Router::new()
        .route("/", get(proxy))
        .fallback(|| async { Problem::not_found().into_response() })
        .with_state(listener)
        .oneshot(request)
        .await
        .unwrap_or_else(|never| match never {})
}

/// `GET /`: the proxy page under the App policy its query names, validated again.
async fn proxy(State(proxy): State<SandboxProxy>, RawQuery(query): RawQuery) -> Response {
    match AppPolicy::from_query(query.as_deref().unwrap_or(""), &proxy.origins) {
        Ok(policy) => pages::proxy_page(&policy, &proxy.origins),
        Err(error) => Problem::new(
            StatusCode::BAD_REQUEST,
            "apps-sandbox-policy-invalid",
            "Invalid sandbox policy",
        )
        .detail(error.to_string())
        .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::header};

    use super::*;

    #[tokio::test]
    async fn sandbox_proxy_requires_its_exact_forwarded_authority() {
        const SANDBOX: &str = "sandbox.apps.veoveo.example:8443";
        let origins = AppOrigins::new(
            "https://veoveo.example",
            format!("https://{SANDBOX}").parse().unwrap(),
        )
        .unwrap();
        let router = SandboxProxy::new(origins, None, None).router();

        for (path, forwarded, expected) in [
            (
                "/",
                &["SANDBOX.apps.veoveo.example:8443"][..],
                StatusCode::OK,
            ),
            ("/other", &[SANDBOX][..], StatusCode::NOT_FOUND),
            ("/", &[][..], StatusCode::NOT_FOUND),
            (
                "/",
                &["unused.apps.veoveo.example:8443"][..],
                StatusCode::NOT_FOUND,
            ),
            (
                "/",
                &["sandbox.apps.veoveo.example"][..],
                StatusCode::NOT_FOUND,
            ),
            ("/", &[SANDBOX, SANDBOX][..], StatusCode::NOT_FOUND),
            (
                "/",
                &["sandbox.apps.veoveo.example:8443, unused.apps.veoveo.example:8443"][..],
                StatusCode::NOT_FOUND,
            ),
        ] {
            let mut request = Request::get(path).header(header::HOST, SANDBOX);
            for value in forwarded {
                request = request.header("x-forwarded-host", *value);
            }
            let response = router
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{path} {forwarded:?}");
        }
    }
}
