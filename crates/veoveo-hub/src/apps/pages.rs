//! The Apps host's documents: each App's host page, the sandbox proxy page, the host
//! script, and the plain pages that say why no App opens.
use std::{collections::BTreeMap, sync::LazyLock};

use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use rmcp::model::Resource;
use serde::Serialize;
use sha2::{Digest, Sha256};
use veoveo_hub_sdk::apps::{UiCsp, app_entry, is_app_resource};

use super::{
    csp::{AppPolicy, PolicyError},
    origins::AppOrigins,
    route::AppView,
};
use crate::{contract::PrincipalDisplayName, person::Email};

/// The host page's script, served at [`host_script_path`].
const HOST_JS: &str = include_str!("host.js");
/// The sandbox proxy's page, whose host origin the Hub fills in.
const PROXY_HTML: &str = include_str!("proxy.html");
const HOST_ORIGIN_SLOT: &str = "\"{{HOST_ORIGIN}}\"";
const HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";
/// Where the host page loads its script: a path named by the script's own digest, so a
/// cache anywhere between the Hub and the browser may keep it for good, and a new Hub's
/// host pages, which no cache keeps, name its new script.
static HOST_SCRIPT: LazyLock<String> = LazyLock::new(|| {
    let digest = Sha256::digest(HOST_JS.as_bytes());
    format!("/apps/host-{}.js", hex::encode(&digest[..16]))
});

pub fn host_script_path() -> &'static str {
    &HOST_SCRIPT
}

const HOME_JS: &str = include_str!("home.js");

pub(super) fn home_script_path() -> &'static str {
    static PATH: LazyLock<String> = LazyLock::new(|| {
        let digest = Sha256::digest(HOME_JS.as_bytes());
        format!("/apps/home-{}.js", hex::encode(&digest[..16]))
    });
    &PATH
}

pub(super) fn home_script() -> Response {
    script(HOME_JS)
}

/// What the host page tells its script, as JSON data.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HostConfig<'a> {
    uri: &'a str,
    title: &'a str,
    proxy: String,
    sandbox: &'a str,
    csp: UiCsp,
    host: HostInfo,
    /// The App's server's app origin, when the server declares one: a target of
    /// `ui/open-link` the host opens.
    #[serde(skip_serializing_if = "Option::is_none")]
    app_origin: Option<String>,
    /// The path on this origin under which `ui/open-link` opens the further programs of
    /// the signed-in person's own Computer.
    computer_apps: &'static str,
    /// The path on this origin under which `ui/open-link` opens a file on the content
    /// domain, through its page.
    view_pages: &'static str,
    /// The path on this origin under which `ui/open-link` opens another App's page, which
    /// admits the person as any page does.
    app_pages: &'static str,
    app_origin_return_bytes: usize,
    /// Canonical App paths with admitted full-page destinations.
    app_destinations: &'a BTreeMap<String, String>,
}

#[derive(Serialize)]
struct HostInfo {
    name: &'static str,
    version: &'static str,
}

/// JSON a `<script type="application/json">` element can hold: no `<`, `>` or `&` that
/// could end it.
pub(crate) fn script_json(value: &impl Serialize) -> String {
    serde_json::to_string(value)
        .expect("host data serializes")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

pub(crate) fn escaped(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Display data rendered only in the trusted Hub document.
pub(super) struct Account {
    pub(super) name: Option<PrincipalDisplayName>,
    pub(super) email: Option<Email>,
}

impl Account {
    pub(super) fn markup(&self) -> String {
        let caption = if self.name.is_some() || self.email.is_some() {
            "Signed in as"
        } else {
            "Signed in"
        };
        let mut body = format!(
            "<div id=\"hub-account\" class=\"account\"><span class=\"account-label\">{caption}</span>",
        );
        let email = self.email.as_ref().map(Email::as_str);
        if let Some(name) = self
            .name
            .as_ref()
            .map(PrincipalDisplayName::as_str)
            .filter(|name| !email.is_some_and(|email| name.eq_ignore_ascii_case(email)))
        {
            body.push_str(&format!(
                "<bdi class=\"account-name\">{}</bdi>",
                escaped(name)
            ));
        }
        if let Some(email) = email {
            body.push_str(&format!(
                "<bdi class=\"account-email\">{}</bdi>",
                escaped(email)
            ));
        } else if self.name.is_none() {
            body.push_str("<span class=\"account-label\">Account details unavailable</span>");
        }
        body.push_str("</div>");
        body
    }
}

pub(crate) fn private(mut response: Response, policy: &str) -> Response {
    let headers = response.headers_mut();
    let cache_control = if headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value == HTML_CONTENT_TYPE)
    {
        "private, no-store, no-transform"
    } else {
        "private, no-store"
    };
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    match HeaderValue::from_str(policy) {
        Ok(policy) => {
            headers.insert(header::CONTENT_SECURITY_POLICY, policy);
            response
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub(crate) fn html(status: StatusCode, body: String) -> Response {
    (status, [(header::CONTENT_TYPE, HTML_CONTENT_TYPE)], body).into_response()
}

/// The host page of `view`: its script and the App's data, under the host's policy.
pub(super) fn host_page(
    view: &AppView,
    title: &str,
    policy: &AppPolicy,
    origins: &AppOrigins,
    app_origin: Option<String>,
    app_destinations: &BTreeMap<String, String>,
    account: &Account,
) -> Response {
    let digest = ProxyDocument::new(policy, origins).digest();
    let mut proxy = format!("{}/?digest={digest}", origins.sandbox());
    let query = policy.query();
    if !query.is_empty() {
        proxy.push('&');
        proxy.push_str(&query);
    }
    let config = HostConfig {
        uri: view.uri(),
        title,
        proxy,
        sandbox: origins.sandbox(),
        csp: policy.csp(),
        host: HostInfo {
            name: "veoveo-hub",
            version: env!("CARGO_PKG_VERSION"),
        },
        app_origin,
        computer_apps: "/computer/apps/",
        view_pages: "/view/",
        app_pages: "/apps/",
        app_origin_return_bytes: super::server_origin::MAX_RETURN_PATH,
        app_destinations,
    };
    let body = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"color-scheme\" content=\"light dark\">\
         <title>{}</title>\
         <script type=\"application/json\" id=\"app\">{}</script>\
         <script src=\"{}\" defer></script></head><body>\
         <header id=\"hub-app-header\"><a href=\"/\" aria-label=\"Veoveo home\">Veoveo</a>{}</header>\
         </body></html>\n",
        escaped(title),
        script_json(&config),
        host_script_path(),
        account.markup(),
    );
    let policy = format!(
        "default-src 'none'; script-src 'self'; connect-src 'self'; frame-src {}; \
         img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        origins.sandbox()
    );
    private(html(StatusCode::OK, body), &policy)
}

/// The host page's script, immutable at its path.
pub(super) fn host_script() -> Response {
    script(HOST_JS)
}

fn script(source: &'static str) -> Response {
    let mut response = (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        source,
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Only the inert frame wrapper is shared between visits. The App itself
/// always arrives through the admitted host's fresh bridge read.
struct ProxyDocument {
    body: String,
    csp: String,
}

impl ProxyDocument {
    fn new(policy: &AppPolicy, origins: &AppOrigins) -> Self {
        Self {
            body: PROXY_HTML.replace(HOST_ORIGIN_SLOT, &script_json(&origins.host())),
            csp: policy.header(origins),
        }
    }

    fn digest(&self) -> String {
        let hash = Sha256::new()
            .chain_update(&self.body)
            .chain_update([0])
            .chain_update(&self.csp)
            .finalize();
        hex::encode(&hash[..16])
    }
}

pub(super) fn proxy_page(query: &str, origins: &AppOrigins) -> Result<Response, PolicyError> {
    let (digest, policy) = match query.strip_prefix("digest=") {
        Some(value) => {
            let (digest, rest) = value.split_once('&').unwrap_or((value, ""));
            (Some(digest), rest)
        }
        None => (None, query),
    };
    let document = ProxyDocument::new(&AppPolicy::from_query(policy, origins)?, origins);
    if digest.is_some_and(|expected| expected != document.digest()) {
        return Err(PolicyError::Query);
    }
    let mut response = private(html(StatusCode::OK, document.body), &document.csp);
    if digest.is_some() && response.status() == StatusCode::OK {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=31536000, immutable, no-transform"),
        );
    }
    Ok(response)
}

/// The way in: the Hub's own top.
pub(crate) const HOME: &str = "/";
pub(crate) const CATALOG: &str = "/catalog";

/// One App on the home page.
struct HomeApp {
    path: String,
    title: String,
    description: String,
    /// An icon the page holds itself, since it loads nothing from elsewhere.
    icon: Option<String>,
}

/// The Apps among `resources`, by title.
fn home_apps(resources: &[Resource], destinations: &BTreeMap<String, String>) -> Vec<HomeApp> {
    let mut apps: Vec<HomeApp> = resources
        .iter()
        .filter(|resource| is_app_resource(resource))
        .filter_map(|resource| {
            let view = AppView::from_uri(&resource.uri)?;
            let path = view.path();
            let path = match app_entry(resource.meta.as_ref()).ok()? {
                Some(_) => destinations.get(&path)?.clone(),
                None => path,
            };
            Some(HomeApp {
                path,
                title: resource
                    .title
                    .clone()
                    .unwrap_or_else(|| resource.name.clone()),
                description: resource.description.clone().unwrap_or_default(),
                icon: resource
                    .icons
                    .iter()
                    .flatten()
                    .map(|icon| icon.src.clone())
                    .find(|src| src.starts_with("data:image/")),
            })
        })
        .collect();
    apps.sort_by_key(|app| (app.title.to_lowercase(), app.path.clone()));
    apps
}

/// The home page: a card for each App the person sees, the catalog and their Computer. Every value from a
/// server is escaped. Only the trusted host refreshes the document.
pub(super) fn home_page(
    resources: &[Resource],
    destinations: &BTreeMap<String, String>,
    account: &Account,
    partial: bool,
) -> Response {
    let mut cards = String::new();
    for app in home_apps(resources, destinations) {
        let icon = match &app.icon {
            Some(src) => format!("<img src=\"{}\" alt=\"\">", escaped(src)),
            None => {
                let letter = app.title.chars().next().unwrap_or('?').to_uppercase();
                format!("<span>{}</span>", escaped(&letter.to_string()))
            }
        };
        cards.push_str(&format!(
            "<a class=\"card\" data-app href=\"{}\"><span class=\"icon\">{icon}</span>\
             <span class=\"text\"><b>{}</b><small>{}</small></span></a>\n",
            escaped(&app.path),
            escaped(&app.title),
            escaped(&app.description),
        ));
    }
    let notice = if partial {
        r#"<p role="status" data-partial>Some apps haven’t responded. <a href="/">Retry discovery</a></p>"#
    } else {
        ""
    };
    let script = home_script_path();
    let body = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"color-scheme\" content=\"light dark\"><title>Veoveo</title>\
         <style>{HOME_STYLE}</style><script defer src=\"{script}\"></script></head><body><main data-home>\
         <header class=\"home-header\"><h1>Veoveo</h1>{}</header>{notice}\
         <nav class=\"grid\">\n{cards}\
         <a class=\"card\" href=\"{CATALOG}\"><span class=\"icon\"><span>C</span></span>\
         <span class=\"text\"><b>Catalog</b><small>Explore tools, contracts and record descriptions for your profile.</small></span></a>\n\
         <a class=\"card\" href=\"/computer\"><span class=\"icon\"><span>&gt;_</span></span>\
         <span class=\"text\"><b>Your Computer</b><small>Your own sandbox, with its terminal and agents.</small></span></a>\n\
         </nav></main></body></html>\n",
        account.markup(),
    );
    private(
        html(StatusCode::OK, body),
        "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; \
         form-action 'none'; frame-ancestors 'none'",
    )
}

/// Retry the original canonical URL without disclosing a provider or guessing a target.
pub(super) fn retry_entry() -> Response {
    let body = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Checking app availability</title><style>{HOME_STYLE}</style></head>
        <body><main><h1>Checking app availability</h1>
        <p role="status">Discovery hasn’t finished. <a href="">Try again</a> <a href="/">All apps</a></p>
        </main></body></html>"#
    );
    let mut response = private(
        html(StatusCode::SERVICE_UNAVAILABLE, body),
        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
    response
}

const HOME_STYLE: &str = ":root{color-scheme:light dark;--bg:#fff;--soft:#f4f5f7;--fg:#16181d;--muted:#5b616e;--line:#e1e4e9;--accent:#2557d6}\
@media(prefers-color-scheme:dark){:root{--bg:#14161a;--soft:#1e2127;--fg:#e8eaee;--muted:#9aa1ad;--line:#2c3038;--accent:#7aa2ff}}\
*{box-sizing:border-box}html,body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.45 system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif}\
main p[role=status]{color:var(--muted);margin:0 0 20px}main p a{color:var(--accent);margin-left:6px}main{max-width:960px;margin:0 auto;padding:48px 20px}\
.home-header{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px 24px;margin:0 0 28px}\
h1{margin:0;font-size:26px}.account{display:flex;flex-wrap:wrap;align-items:baseline;gap:3px 9px;min-width:0;overflow-wrap:anywhere;font-size:13px}\
.account-label,.account-name:has(+ .account-email){color:var(--muted)}.account-email,.account-name:last-child{font-weight:600}\
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,280px),1fr));gap:12px}\
.card{display:flex;gap:14px;align-items:flex-start;padding:16px;border:1px solid var(--line);border-radius:12px;color:inherit;text-decoration:none;min-width:0}\
.card:hover,.card:focus-visible{border-color:var(--accent);outline:none;background:var(--soft)}\
.icon{flex:none;width:40px;height:40px;border-radius:10px;background:var(--soft);display:grid;place-items:center;font-weight:600;color:var(--muted);overflow:hidden}\
.icon img{width:24px;height:24px}.text{display:grid;gap:2px;min-width:0}.text small{color:var(--muted);font-size:13px}";

/// A plain page that says why no App opens.
pub(crate) fn message(status: StatusCode, title: &str, text: &str) -> Response {
    let body = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{0}</title></head>\
         <body><h1>{0}</h1><p>{1}</p></body></html>\n",
        escaped(title),
        escaped(text),
    );
    private(
        html(status, body),
        "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_label_handles_unavailable_details_and_an_email_named_account() {
        let unavailable = Account {
            name: None,
            email: None,
        };
        let markup = unavailable.markup();
        assert!(markup.contains("Account details unavailable"));
        assert!(!markup.contains("Signed in as"));
        let account = Account {
            name: Some(PrincipalDisplayName::new("USER@EXAMPLE.TEST").unwrap()),
            email: Some(Email::parse("user@example.test").unwrap()),
        };
        let markup = account.markup();
        assert!(markup.contains("Signed in as"));
        assert!(markup.contains("<bdi class=\"account-email\">user@example.test</bdi>"));
        assert!(!markup.contains("account-name"));
    }

    #[test]
    fn host_data_cannot_end_its_script_element() {
        let data =
            script_json(&serde_json::json!({"title": "</script><script>alert(1)</script>&"}));
        assert!(!data.contains('<') && !data.contains('>') && !data.contains('&'));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&data).unwrap()["title"],
            "</script><script>alert(1)</script>&"
        );
    }

    #[test]
    fn the_proxy_page_names_its_host_once_and_runs_no_markup_from_it() {
        assert_eq!(PROXY_HTML.matches(HOST_ORIGIN_SLOT).count(), 1);
        let origins = AppOrigins::new(
            "https://veoveo.example",
            "https://sandbox.apps.veoveo.example".parse().unwrap(),
        )
        .unwrap();
        let response = proxy_page("", &origins).unwrap();
        assert_eq!(
            response.headers()[header::CONTENT_SECURITY_POLICY],
            AppPolicy::default().header(&origins).as_str()
        );
    }
}
