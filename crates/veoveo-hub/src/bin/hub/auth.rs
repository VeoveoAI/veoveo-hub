use crate::{
    runtime::{AppState, current_catalog, public_authorization_server},
    tokens::authorization_server_jwks_from_signing_key,
};
use axum::{
    Json,
    extract::{Path as AxumPath, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CACHE_CONTROL, CONTENT_TYPE},
    },
    response::IntoResponse,
};
use veoveo_hub_sdk::HubProfileId;
pub(super) async fn protected_resource_metadata(
    State(state): State<AppState>,
    AxumPath(profile): AxumPath<String>,
) -> impl IntoResponse {
    let Ok(profile_id) = HubProfileId::parse(profile) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let catalog = current_catalog(&state.catalog);
    match catalog.protected_resource_metadata(&profile_id) {
        Ok(metadata) => {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            (StatusCode::OK, headers, Json(metadata)).into_response()
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(super) async fn authorization_server_metadata(
    State(state): State<AppState>,
) -> impl IntoResponse {
    let catalog = current_catalog(&state.catalog);
    let Some(authorization_server) = public_authorization_server(&catalog, &state.public_base_url)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match catalog.authorization_server_metadata_for_server(&authorization_server.id) {
        Ok(mut metadata) => {
            metadata.jwks_uri = Some(format!(
                "{}/oauth/jwks.json",
                state.public_base_url.trim_end_matches('/')
            ));
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            (StatusCode::OK, headers, Json(metadata)).into_response()
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(super) async fn authorization_server_jwks(
    State(state): State<AppState>,
) -> axum::response::Response {
    let catalog = current_catalog(&state.catalog);
    let Some(authorization_server) = public_authorization_server(&catalog, &state.public_base_url)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let jwks =
        match authorization_server_jwks_from_signing_key(&catalog, authorization_server).await {
            Ok(jwks) => jwks,
            Err(err) => {
                tracing::error!("failed to build authorization server JWKS: {err}");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(veoveo_hub::registration::JWK_SET_MEDIA_TYPE),
    );
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300, must-revalidate"),
    );
    (StatusCode::OK, headers, Json(jwks)).into_response()
}

pub(super) use veoveo_hub::http::authenticate_profile as authenticate_mcp;

#[cfg(test)]
mod tests {
    use veoveo_hub::http::auth_support::AccessTokenSigningKey;

    #[test]
    fn access_token_jwks_contains_only_the_public_ml_dsa_87_key() {
        let key = AccessTokenSigningKey::from_base64(
            "MDQCAQAwCwYJYIZIAWUDBAMTBCKAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g",
        )
        .unwrap();
        let jwks = serde_json::to_value(key.jwks().unwrap()).unwrap();
        let public = &jwks["keys"][0];
        assert_eq!(public["kty"], "AKP");
        assert_eq!(public["alg"], "ML-DSA-87");
        assert_eq!(public["kid"], key.key_id().as_str());
        assert!(public.get("priv").is_none());
        assert_eq!(jwks["keys"].as_array().unwrap().len(), 1);
        let token = key.sign(&serde_json::json!({"sub": "s"})).unwrap();
        let header: serde_json::Value = serde_json::from_slice(
            &base64::Engine::decode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                token.split('.').next().unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            header,
            serde_json::json!({"alg": "ML-DSA-87", "typ": "at+jwt", "kid": key.key_id()})
        );
    }
}
