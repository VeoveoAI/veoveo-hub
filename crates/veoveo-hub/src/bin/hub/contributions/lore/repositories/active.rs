//! Project exact sources of selected MCP declarations through native read grants.
use super::{
    AdminState, AuthenticatedSubject, Extension, Json, Lore, Problem, RepositoryId, Response,
    State, StatusCode, listing_unavailable,
};
use axum::{
    http::{HeaderValue, header::CACHE_CONTROL},
    response::IntoResponse,
};
use serde::Serialize;

use veoveo_hub::{
    execution::admit_execution,
    factory::{Revision, serving_sources},
};
use veoveo_hub_sdk::{
    DeploymentId, ServerSlug, registration::RouteAccess, skills::scoped_template,
};

#[derive(Serialize)]
struct ActiveSource {
    id: RepositoryId,
    name: String,
    server: ServerSlug,
    deployment: DeploymentId,
    branch: String,
    revision: Revision,
    roots: Vec<String>,
}

pub(super) async fn list(
    State(state): State<AdminState>,
    Extension(mut subject): Extension<AuthenticatedSubject>,
) -> Result<Response, Problem> {
    let snapshot = state.catalog.snapshot();
    let catalog = snapshot.catalog();
    let capture = admit_execution(&state.hub_state, catalog, &mut subject)
        .await
        .map_err(|_| listing_unavailable())?;
    let selected = catalog.registrations().selected(&capture.composition);
    let principal = &subject.principal;
    let tenant = principal.tenant.as_ref().ok_or_else(|| {
        Problem::new(
            StatusCode::FORBIDDEN,
            "repository-listing-forbidden",
            "Listing sources requires a tenant",
        )
    })?;
    let section = Lore::of(catalog).map_err(|_| listing_unavailable())?;
    let deployment = section
        .sole_deployment()
        .map_err(|_| listing_unavailable())?;
    let readable = section
        .held_repositories(&deployment.id, tenant, &principal.id)
        .map(|(repository, _)| (repository.id.as_str(), repository))
        .collect::<std::collections::HashMap<_, _>>();
    let mut sources = Vec::new();
    for source in serving_sources(state.hub_state.platform_store(), &selected)
        .await
        .map_err(|_| listing_unavailable())?
    {
        let Some(repository) = readable.get(source.repository.as_str()) else {
            continue;
        };
        let Some(provider) = selected.deployment(&source.deployment) else {
            continue;
        };
        if !catalog.reaches(principal, provider) {
            continue;
        }
        let roots = content_roots(
            &provider.slug,
            provider.uri_scheme.as_str(),
            &provider.authorization.requirements,
        );
        if roots.is_empty() {
            continue;
        }
        sources.push(ActiveSource {
            id: repository.id.clone(),
            name: repository.title.clone(),
            server: provider.slug.clone(),
            deployment: source.deployment,
            branch: source.branch,
            revision: source.revision,
            roots,
        });
    }
    if state.catalog.snapshot().generation() != snapshot.generation() {
        return Err(listing_unavailable());
    }
    let mut response = Json(serde_json::json!({"sources":sources})).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

fn content_roots(
    slug: &ServerSlug,
    scheme: &str,
    routes: &veoveo_hub_sdk::registration::Requirements,
) -> Vec<String> {
    let prefix = format!("{scheme}://content/");
    let scoped =
        routes.resource_templates.get(&scoped_template(slug)) == Some(&RouteAccess::Authenticated);
    routes
        .resources
        .iter()
        .filter_map(|(uri, access)| {
            let root = uri.as_str().strip_prefix(&prefix)?;
            (*access == RouteAccess::Authenticated
                && valid_root(root)
                && (root != "skills" || scoped))
                .then(|| root.to_owned())
        })
        .collect()
}

fn valid_root(root: &str) -> bool {
    root.len() <= 64
        && root.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && !root.ends_with('-')
        && root
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_authenticated_declarations_belonging_to_the_provider_count() {
        let slug = ServerSlug::parse("library").unwrap();
        let mut routes = veoveo_hub_sdk::registration::Requirements::default();
        let restricted = RouteAccess::Permission(
            veoveo_types::PermissionName::parse("library.private.read").unwrap(),
        );
        for (uri, policy) in [
            ("books://content/models", RouteAccess::Authenticated),
            ("books://content/skills", RouteAccess::Authenticated),
            ("books://content/private", restricted.clone()),
            ("other://content/public", RouteAccess::Authenticated),
            ("books://content/notes/more", RouteAccess::Authenticated),
            ("books://content/notes?rev=main", RouteAccess::Authenticated),
        ] {
            routes
                .resources
                .insert(veoveo_types::ResourceUri::new(uri).unwrap(), policy);
        }
        assert_eq!(content_roots(&slug, "books", &routes), ["models"]);
        routes
            .resource_templates
            .insert(scoped_template(&slug), restricted);
        assert_eq!(content_roots(&slug, "books", &routes), ["models"]);
        routes
            .resource_templates
            .insert(scoped_template(&slug), RouteAccess::Authenticated);
        assert_eq!(content_roots(&slug, "books", &routes), ["models", "skills"]);
    }

    #[test]
    fn activation_needs_an_exact_root_and_cannot_name_another_path() {
        for root in ["models", "review-3", "observations"] {
            assert!(super::valid_root(root));
        }
        for root in [
            "",
            "../private",
            "a/b",
            "a%2Fb",
            "A",
            "-a",
            "a-",
            "a#b",
            "a?b",
            "a.b",
            &"a".repeat(65),
        ] {
            assert!(!super::valid_root(root));
        }
    }
}
