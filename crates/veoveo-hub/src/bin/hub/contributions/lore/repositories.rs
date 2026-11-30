//! A person creates a Lore repository and owns it, in one step: `POST
//! /lore/{profile}/repositories` with `{"name": …}` and an optional `"id"`, for any
//! authenticated caller with a tenant, directly or through a server that calls the Hub
//! for them. The Hub creates the repository in the installation's one Lore deployment
//! as the caller, with a Lore login token it issues for them, so Lore records them as its
//! creator; Lore tells the Hub of the creation (`resources.rs`), which registers the
//! repository and assigns the caller its owner in one control-plane revision. The route
//! then publishes the same registration, which a repository Lore created before telling
//! the Hub still needs, and answers once it is active in this process, so the caller's
//! next repository token holds it. Calling again with the `id` of a repository Lore
//! records the caller as creating registers it; nobody else can claim it, and an owner
//! assignment an administrator removed stays removed. Owners share it (`sharing.rs`), and
//! an owner deletes it with Lore (`resources.rs`). `GET` lists the repositories the caller
//! may read, from the grants the Hub answers Lore's own listing with (`catalog.rs`).
use anyhow::{Context, Result};
use axum::{
    Extension, Json, Router,
    extract::{Query, State},
    http::{HeaderValue, StatusCode, header::CACHE_CONTROL},
    response::{IntoResponse, Response},
    routing::get,
};
use futures::{StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use veoveo_hub::{
    AuthenticatedSubject, control_plane::HubControlPlaneRevisionSource, http::ProfileAuthState,
    new_hub_control_plane_revision_id, problem::Problem, token_profile::TokenIssueError,
};

use super::{
    BranchId, Lore, Owned, OwnershipRefused, RepositoryId,
    person::{issue, issue_login},
    publication::{Author, Publisher},
    repository_client::{Client, NativeRefusal},
    repository_metadata::{self, TextPredicate},
    sharing::Level,
};
use crate::runtime::AdminState;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    name: String,
    /// The repository to create, or to register when Lore records the caller as having
    /// created it; a new ID when omitted.
    #[serde(default)]
    id: Option<RepositoryId>,
}

#[derive(Serialize)]
struct Created {
    id: RepositoryId,
    name: String,
    /// What the repository is cloned from: `<deployment endpoint>/<id>`.
    remote: String,
}

pub(crate) fn router(state: AdminState, auth: ProfileAuthState) -> Router {
    Router::new()
        .route("/lore/{profile}/repositories", get(list).post(create))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            auth,
            veoveo_hub::http::authenticate_profile,
        ))
}

/// 16 random bytes in lowercase hexadecimal, the form of Lore's IDs.
pub(super) fn random_hex() -> Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|error| anyhow::anyhow!("random source: {error}"))?;
    Ok(hex::encode(bytes))
}

#[derive(Serialize)]
struct Listed {
    id: RepositoryId,
    name: String,
    access: Level,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListingQuery {
    metadata_key: Option<String>,
    metadata_text: Option<String>,
}

impl ListingQuery {
    fn predicate(self) -> Result<Option<TextPredicate>, Problem> {
        match (self.metadata_key, self.metadata_text) {
            (None, None) => Ok(None),
            (Some(key), Some(text))
                if !key.is_empty() && key.len() <= 256 && text.len() <= 4096 =>
            {
                Ok(Some(TextPredicate { key, text }))
            }
            _ => Err(Problem::new(
                StatusCode::BAD_REQUEST,
                "invalid-repository-metadata-predicate",
                "Supply both a bounded metadata key and exact text value",
            )),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TextListed {
    id: RepositoryId,
    name: String,
    access: Level,
    default_branch: String,
    matched_metadata: TextMatch,
}

#[derive(Serialize)]
struct TextMatch {
    key: String,
    text: String,
}

async fn list(
    State(state): State<AdminState>,
    Extension(subject): Extension<AuthenticatedSubject>,
    Query(query): Query<ListingQuery>,
) -> Result<Response, Problem> {
    let principal = &subject.principal;
    let tenant = principal.tenant.as_ref().ok_or_else(|| {
        Problem::new(
            StatusCode::FORBIDDEN,
            "repository-listing-forbidden",
            "Listing repositories requires a tenant",
        )
    })?;
    let section = Lore::of(&state.catalog.current()).map_err(|error| {
        tracing::error!("the Lore section is unreadable: {error:#}");
        listing_unavailable()
    })?;
    let deployment = section.sole_deployment().map_err(|reason| {
        tracing::error!("listing repositories has no Lore deployment: {reason}");
        listing_unavailable()
    })?;
    if let Some(filter) = query.predicate()? {
        let mut repositories = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            let token = issue_login(
                &state.catalog.current(),
                &deployment.id,
                tenant,
                &principal.id,
            )
            .await
            .map_err(|_| anyhow::anyhow!("native listing credential unavailable"))?;
            let mut client = Client::connect(deployment)
                .await
                .context("native repository connection failed")?;
            let records = client.list(&token.access_token).await?;
            let mut native = records
                .into_iter()
                .map(|record| (hex::encode(&record.id), record))
                .collect::<HashMap<_, _>>();
            let held = section
                .held_repositories(&deployment.id, tenant, &principal.id)
                .collect::<Vec<_>>();
            anyhow::ensure!(held.len() <= 4096, "held repository listing exceeds bound");
            let http = super::files::client().context("native metadata HTTP client unavailable")?;
            futures::stream::iter(held)
                .map(|(registered, actions)| {
                    let record = native.remove(registered.id.as_str());
                    let mut client = client.clone();
                    let http = &http;
                    let filter = &filter;
                    let state = &state;
                    async move {
                        // Issue against the current catalog for this exact repository,
                        // not the login token used only by the native catalog list.
                        let scoped = issue(
                            &state.catalog.current(),
                            &principal.id,
                            &deployment.id,
                            &registered.id,
                        )
                        .await
                        .map_err(|_| anyhow::anyhow!("native metadata credential unavailable"))?;
                        let Some(record) = record else {
                            client
                                .omitted_is_absent(&registered.id, &scoped.access_token)
                                .await?;
                            return Ok::<_, anyhow::Error>(None);
                        };
                        if !repository_metadata::matches(
                            http,
                            deployment.http_endpoint.as_ref(),
                            &record,
                            filter,
                            &scoped.access_token,
                        )
                        .await?
                        {
                            return Ok::<_, anyhow::Error>(None);
                        }
                        Ok(Some(TextListed {
                            id: registered.id.clone(),
                            name: record.name,
                            access: Level::of(&actions),
                            default_branch: record.default_branch_name,
                            matched_metadata: TextMatch {
                                key: filter.key.clone(),
                                text: filter.text.clone(),
                            },
                        }))
                    }
                })
                .buffer_unordered(repository_metadata::CONCURRENT_READS)
                .try_filter_map(|record| async move { Ok(record) })
                .try_collect::<Vec<_>>()
                .await
        })
        .await
        .map_err(|_| {
            tracing::warn!(
                phase = "native-metadata-deadline",
                "repository metadata discovery unavailable"
            );
            listing_unavailable()
        })?
        .map_err(|error: anyhow::Error| {
            tracing::warn!(phase = "native-metadata-discovery",
                    native_code = ?error.downcast_ref::<NativeRefusal>().map(|error| error.0),
                    reason = %error,
                    "repository metadata discovery unavailable");
            listing_unavailable()
        })?;
        repositories.sort_by(|left, right| left.id.as_str().cmp(right.id.as_str()));
        let mut response = Json(serde_json::json!({"repositories":repositories,
            "metadataFilter":TextMatch { key: filter.key, text: filter.text }}))
        .into_response();
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(response);
    }
    let mut repositories = section
        .held_repositories(&deployment.id, tenant, &principal.id)
        .map(|(repository, actions)| Listed {
            id: repository.id.clone(),
            name: repository.title.clone(),
            access: Level::of(&actions),
        })
        .collect::<Vec<_>>();
    repositories.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
    let mut response = Json(serde_json::json!({ "repositories": repositories })).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

fn listing_unavailable() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "repository-listing-unavailable",
        "Listing repositories is unavailable",
    )
}

async fn create(
    State(state): State<AdminState>,
    Extension(subject): Extension<AuthenticatedSubject>,
    veoveo_http::RequestJson(request): veoveo_http::RequestJson<CreateRequest>,
) -> Response {
    let principal = &subject.principal;
    let Some(tenant) = principal.tenant.as_ref() else {
        return Problem::new(
            StatusCode::FORBIDDEN,
            "repository-creation-forbidden",
            "Repository creation requires a tenant",
        )
        .into_response();
    };
    let catalog = state.catalog.current();
    let deployment = match Lore::of(&catalog)
        .map_err(|error| error.to_string())
        .and_then(|section| {
            section
                .sole_deployment()
                .cloned()
                .map_err(|reason| reason.to_owned())
        }) {
        Ok(deployment) => deployment,
        Err(reason) => {
            tracing::error!("repository creation has no Lore deployment: {reason}");
            return unavailable()
                .detail("the installation registers no single Lore deployment")
                .into_response();
        }
    };
    let ids = (|| -> Result<(RepositoryId, BranchId)> {
        let id = match &request.id {
            Some(id) => id.clone(),
            None => RepositoryId::parse(random_hex()?)?,
        };
        Ok((id, BranchId::parse(random_hex()?)?))
    })();
    let (id, branch) = match ids {
        Ok(ids) => ids,
        Err(error) => {
            tracing::error!("failed to choose a repository ID: {error:#}");
            return Problem::internal().into_response();
        }
    };
    // Whether the caller creates it now: Lore's own creation registers it before this
    // route publishes, so the publication alone does not tell.
    let registered_before = Lore::of(&catalog).is_ok_and(|section| {
        section
            .repositories
            .iter()
            .any(|r| r.deployment == deployment.id && r.id == id)
    });

    // Lore creates it as the caller, or answers the existing repository of that ID and
    // name with its record, whose creator then decides.
    let token = match issue_login(&catalog, &deployment.id, tenant, &principal.id).await {
        Ok(token) => token,
        Err(TokenIssueError::Denied(error)) => {
            tracing::info!(principal = %principal.id, "no Lore token for repository creation: {error:#}");
            return Problem::new(
                StatusCode::FORBIDDEN,
                "repository-creation-forbidden",
                "The Hub issues the caller no Lore token",
            )
            .into_response();
        }
        Err(TokenIssueError::Unavailable(error)) => {
            tracing::error!("failed to issue a Lore token for repository creation: {error:#}");
            return unavailable()
                .detail("the Hub could not issue a Lore token")
                .into_response();
        }
    };
    let created = async {
        Client::connect(&deployment)
            .await?
            .create_repository(&id, &branch, &request.name, "", &token.access_token)
            .await
    }
    .await;
    let repository = match created {
        Ok(repository) => repository,
        Err(error) => return refused_by_lore(&error),
    };
    if hex::encode(&repository.id) != id.as_str() || repository.creator != principal.id.as_str() {
        return Problem::new(
            StatusCode::CONFLICT,
            "repository-claimed",
            "Another person created this repository",
        )
        .detail("Lore records another creator for a repository of this ID")
        .into_response();
    }

    // One revision registers it and assigns the caller its owner.
    let author = Author {
        source: HubControlPlaneRevisionSource::Contribution,
        principal: &principal.id,
        tenant: Some(tenant),
        audit: &subject.audit_context(),
    };
    let published = Publisher::of(&state)
        .publish(
            &author,
            new_hub_control_plane_revision_id,
            || async { Ok(true) },
            |_, section| {
                anyhow::ensure!(
                    section.deployments.iter().any(|d| d.id == deployment.id),
                    "the Lore deployment was withdrawn"
                );
                Ok(section.register_owned(&Owned {
                    deployment: &deployment.id,
                    repository: &id,
                    tenant,
                    principal: &principal.id,
                    title: &repository.name,
                })?)
            },
        )
        .await;
    let published = match published {
        Ok(published) => published,
        Err(error) if error.downcast_ref::<OwnershipRefused>().is_some() => {
            return Problem::new(
                StatusCode::CONFLICT,
                "repository-registered",
                "The repository is registered without the caller as its owner",
            )
            .extension("id", &id)
            .into_response();
        }
        Err(error) => {
            tracing::error!(repository = %id, "created a Lore repository but did not register it: {error:#}");
            return unavailable()
                .detail("The repository was created in Lore but not registered. Call again with this id to register it.")
                .extension("id", &id)
                .into_response();
        }
    };
    let mut remote = deployment.endpoint.clone();
    remote.set_path(&format!("/{id}"));
    let status = if published.is_some() || !registered_before {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let mut response = (
        status,
        Json(Created {
            id,
            name: repository.name,
            remote: remote.to_string(),
        }),
    )
        .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn unavailable() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "repository-creation-unavailable",
        "Repository creation is unavailable",
    )
}

/// Lore's refusal of a creation, as the caller's error.
fn refused_by_lore(error: &anyhow::Error) -> Response {
    match error
        .downcast_ref::<NativeRefusal>()
        .map(|refusal| refusal.0)
    {
        Some(tonic::Code::InvalidArgument) => Problem::new(
            StatusCode::BAD_REQUEST,
            "invalid-repository",
            "Lore refused the repository's name",
        )
        .into_response(),
        Some(tonic::Code::PermissionDenied) => Problem::new(
            StatusCode::CONFLICT,
            "repository-registered",
            "The repository is registered without the caller as its owner",
        )
        .into_response(),
        Some(tonic::Code::AlreadyExists) => Problem::new(
            StatusCode::CONFLICT,
            "repository-exists",
            "Lore holds a repository of this ID or name already",
        )
        .detail("a repository of this ID has another name, or this name belongs to another ID")
        .into_response(),
        _ => {
            tracing::warn!("Lore did not create a repository: {error:#}");
            Problem::new(
                StatusCode::BAD_GATEWAY,
                "lore-unavailable",
                "Lore did not create the repository",
            )
            .into_response()
        }
    }
}

#[cfg(test)]
mod metadata_query_tests {
    use super::*;

    #[test]
    fn ordinary_listing_is_unchanged_and_metadata_requires_both_exact_text_arguments() {
        assert!(ListingQuery::default().predicate().unwrap().is_none());
        let value = ListingQuery {
            metadata_key: Some("app.project".into()),
            metadata_text: Some("true".into()),
        }
        .predicate()
        .unwrap()
        .unwrap();
        assert_eq!(value.key, "app.project");
        assert_eq!(value.text, "true");
        for query in [
            ListingQuery {
                metadata_key: Some("key".into()),
                metadata_text: None,
            },
            ListingQuery {
                metadata_key: None,
                metadata_text: Some("true".into()),
            },
            ListingQuery {
                metadata_key: Some(String::new()),
                metadata_text: Some("true".into()),
            },
            ListingQuery {
                metadata_key: Some("k".repeat(257)),
                metadata_text: Some("true".into()),
            },
            ListingQuery {
                metadata_key: Some("key".into()),
                metadata_text: Some("v".repeat(4097)),
            },
        ] {
            assert!(query.predicate().is_err());
        }
    }
}
