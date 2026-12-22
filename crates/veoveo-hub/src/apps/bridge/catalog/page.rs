//! Trusted native catalog page. The document itself performs no MCP discovery.
use super::super::{AppsService, document_navigation, request_observation, unavailable};
use crate::apps::pages;
use axum::{
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use sha2::{Digest as _, Sha384};
use std::sync::LazyLock;

const DOCUMENT: &str = include_str!("catalog.html");
const SCRIPT: &str = concat!(include_str!("rhai.js"), "\n", include_str!("catalog.js"));
const STYLE: &str = concat!(include_str!("catalog.css"), "\n", include_str!("rhai.css"));

static SCRIPT_PATH: LazyLock<String> = LazyLock::new(|| asset_path(SCRIPT, "js"));
static STYLE_PATH: LazyLock<String> = LazyLock::new(|| asset_path(STYLE, "css"));

fn asset_path(source: &str, extension: &str) -> String {
    format!(
        "/catalog/assets/sha384-{}.{}",
        hex::encode(Sha384::digest(source.as_bytes())),
        extension
    )
}

pub(in crate::apps::bridge) fn script_path() -> &'static str {
    &SCRIPT_PATH
}
pub(in crate::apps::bridge) fn style_path() -> &'static str {
    &STYLE_PATH
}

fn asset(source: &'static str, mime: &'static str) -> Response {
    let mut response = ([(header::CONTENT_TYPE, mime)], source).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}
pub(in crate::apps::bridge) async fn script() -> Response {
    asset(SCRIPT, "text/javascript; charset=utf-8")
}
pub(in crate::apps::bridge) async fn style() -> Response {
    asset(STYLE, "text/css; charset=utf-8")
}

fn render(account: &pages::Account) -> Response {
    let document = DOCUMENT
        .replace("{{SCRIPT_PATH}}", script_path())
        .replace("{{STYLE_PATH}}", style_path())
        .replace("{{ACCOUNT}}", &account.markup());
    pages::private(
        pages::html(StatusCode::OK, document),
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    )
}

pub(in crate::apps::bridge) async fn open(
    State(apps): State<AppsService>,
    request: Request,
) -> Response {
    if request_observation(&request).is_none() {
        return unavailable(&"the request carries no correlation");
    }
    let catalog = apps.catalog.current();
    if catalog
        .runtime
        .as_ref()
        .and_then(|runtime| runtime.computers.as_ref())
        .is_none()
    {
        return pages::message(
            StatusCode::NOT_FOUND,
            "Catalog unavailable",
            "This installation has no browser session.",
        );
    }
    let headers = request.headers();
    let session = match crate::computers::app_session(&apps.hub, &catalog, headers).await {
        Ok(Some((_, session))) => session,
        Ok(None) if document_navigation(headers) => {
            return crate::computers::sign_in_for_entry(pages::CATALOG)
                .unwrap_or_else(|error| unavailable(&error));
        }
        Ok(None) => {
            return pages::message(
                StatusCode::UNAUTHORIZED,
                "Sign-in required",
                "Open the Catalog page to sign in.",
            );
        }
        Err(error) => return unavailable(&error),
    };
    render(&apps.account(&session).await)
}
