use super::ProfileAuthState;
use crate::audit::{Authentication, AuthenticationActivity};
use crate::contract::SecretPurpose;
use crate::contract::{AuthMethod, AuthOutcome, AuthReasonCode};
use crate::control_plane::HubProfile;
use crate::control_plane::{JwksSource, ResourceAuthorizationServer};
use crate::{
    AuthenticatedSubject, BearerError, HubState, problem::Problem, www_authenticate_challenge,
};
use crate::{HubCatalog, HubSecretResolver};
use anyhow::Context;
use axum::{
    http::{HeaderMap, HeaderValue, StatusCode, header::WWW_AUTHENTICATE},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use jsonwebtoken::{Algorithm, EncodingKey, Header, jwk::JwkSet};
use std::time::Instant;
use veoveo_audit_contract::{AuditDraft, AuditOutcome, AuditRequest, AuditTarget};
use veoveo_hub_sdk::HubProfileId;
use veoveo_hub_sdk::ProtectedResourceId;
impl<'a> From<crate::RegisteredProtectedResource<'a>> for AuthAuditTarget<'a> {
    fn from(resource: crate::RegisteredProtectedResource<'a>) -> Self {
        Self {
            profile: resource.profile().map(|profile| &profile.id),
            protected_resource: resource.protected_resource(),
        }
    }
}
impl<'a> From<&crate::RegisteredProtectedResource<'a>> for AuthAuditTarget<'a> {
    fn from(resource: &crate::RegisteredProtectedResource<'a>) -> Self {
        (*resource).into()
    }
}
pub async fn record_auth_audit(
    state: &ProfileAuthState,
    profile: &HubProfile,
    outcome: AuthOutcome,
    reason: AuthReasonCode,
    subject: Option<&AuthenticatedSubject>,
    started_at: Instant,
) -> anyhow::Result<()> {
    if outcome == AuthOutcome::Allow {
        return Ok(());
    }
    record_resource_auth_audit(
        &state.hub_state,
        AuthAuditTarget::from(profile),
        outcome,
        reason,
        subject,
        started_at,
    )
    .await
}

pub async fn record_resource_auth_audit(
    hub_state: &HubState,
    target: AuthAuditTarget<'_>,
    outcome: AuthOutcome,
    reason: AuthReasonCode,
    subject: Option<&AuthenticatedSubject>,
    started_at: Instant,
) -> anyhow::Result<()> {
    // Successful bearer verification belongs to the action/window record.
    if outcome == AuthOutcome::Allow {
        return Ok(());
    }
    let request = subject
        .map(|subject| subject.audit.clone())
        .unwrap_or_else(audit_request);
    let detail = crate::audit::hub_audit().detail(&Authentication {
        activity: AuthenticationActivity::CredentialDenial,
        method: AuthMethod::BearerJwt,
        duration_ms: u64::try_from(started_at.elapsed().as_millis())?,
        session_family: subject.and_then(|subject| subject.access_token.session_family.clone()),
        client: subject.map(|subject| subject.access_token.oauth_client_id.clone()),
        scopes: subject
            .map(|subject| subject.actor.scopes.clone())
            .unwrap_or_default(),
        data_labels: subject
            .map(|subject| subject.actor.data_labels.clone())
            .unwrap_or_default(),
    })?;
    let mut draft =
        AuditDraft::builder(request, detail, AuditOutcome::Denied).target(target.audit_target()?);
    if let Some(reason) = crate::audit::authentication_reason(reason) {
        draft = draft.reason(reason);
    }
    if let Some(subject) = subject {
        draft = draft.actor(subject.audit_actor());
        if let Some(via) = subject.audit_via() {
            draft = draft.via(via);
        }
    }
    hub_state.record_audit(draft.build()?).await
}

#[derive(Clone, Copy)]
pub struct AuthAuditTarget<'a> {
    pub profile: Option<&'a HubProfileId>,
    pub protected_resource: &'a ProtectedResourceId,
}

impl AuthAuditTarget<'_> {
    pub fn audit_target(self) -> anyhow::Result<AuditTarget> {
        match self.profile {
            Some(profile) => crate::audit::profile_target(profile),
            None => crate::audit::protected_resource_target(self.protected_resource),
        }
    }
}

impl<'a> From<&'a HubProfile> for AuthAuditTarget<'a> {
    fn from(profile: &'a HubProfile) -> Self {
        Self {
            profile: Some(&profile.id),
            protected_resource: &profile.protected_resource,
        }
    }
}

pub fn audit_request() -> AuditRequest {
    crate::request_observation::RequestObservation::current()
        .map(|request| request.audit)
        .unwrap_or_else(AuditRequest::background)
}
pub fn auth_audit_error_response(err: anyhow::Error) -> Response {
    tracing::error!("failed to record hub auth audit event: {err:#}");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

pub fn internal_error_response(err: impl std::fmt::Display) -> Response {
    tracing::error!("hub internal error: {err}");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

/// The profile's RFC 6750 §3 bearer challenge: HTTP 401 without an error code when
/// the request carries no bearer credential, 400 for `invalid_request`, 401 for
/// `invalid_token` and 403 for `insufficient_scope`. It names the RFC 9728 metadata of
/// the profile's MCP resource and the scopes the profile requires.
pub fn bearer_challenge(
    state: &ProfileAuthState,
    profile: &HubProfile,
    error: Option<BearerError>,
    reason: &'static str,
) -> Response {
    let metadata_url = format!(
        "{}/.well-known/oauth-protected-resource/mcp/{}",
        state.deployment.base_url(),
        profile.id
    );
    let challenge = www_authenticate_challenge(&metadata_url, &profile.required_scopes, error);
    let Ok(challenge) = HeaderValue::from_str(&challenge) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert(WWW_AUTHENTICATE, challenge);
    tracing::debug!(profile = %profile.id, reason, "hub authorization challenge");
    (headers, challenge_problem(error).detail(reason)).into_response()
}

/// The RFC 6750 §3 bearer challenge of a route that names no profile, before a profile
/// is chosen: HTTP 401 without an error code when the request carries no bearer
/// credential, 400 `invalid_request` for a malformed one, and 401 `invalid_token` when
/// its bearer's audience names no single profile. It names no metadata, since no one
/// profile's resource is the route's.
pub fn audience_challenge(error: Option<BearerError>, reason: &'static str) -> Response {
    let challenge = match error {
        None => HeaderValue::from_static("Bearer"),
        Some(error) => {
            match HeaderValue::from_str(&format!(r#"Bearer error="{}""#, error.code())) {
                Ok(challenge) => challenge,
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
    };
    let mut headers = HeaderMap::new();
    headers.insert(WWW_AUTHENTICATE, challenge);
    tracing::debug!(
        reason,
        "hub authorization challenge for a route naming no profile"
    );
    (headers, challenge_problem(error).detail(reason)).into_response()
}

fn challenge_problem(error: Option<BearerError>) -> Problem {
    match error {
        None => Problem::new(StatusCode::UNAUTHORIZED, "unauthorized", "Unauthorized"),
        Some(BearerError::InvalidRequest) => Problem::new(
            StatusCode::BAD_REQUEST,
            "invalid-request",
            "Invalid request",
        ),
        Some(BearerError::InvalidToken) => {
            Problem::new(StatusCode::UNAUTHORIZED, "invalid-token", "Invalid token")
        }
        Some(BearerError::InsufficientScope) => Problem::new(
            StatusCode::FORBIDDEN,
            "insufficient-scope",
            "Insufficient scope",
        ),
    }
}
pub async fn load_jwks(http: &reqwest::Client, jwks: &JwksSource) -> anyhow::Result<JwkSet> {
    match jwks {
        JwksSource::Remote { jwks_uri } => fetch_jwks(http, jwks_uri.as_str()).await,
        JwksSource::File { path } => {
            let bytes = std::fs::read(path.as_str())?;
            Ok(serde_json::from_slice::<JwkSet>(&bytes)?)
        }
    }
}

async fn fetch_jwks(http: &reqwest::Client, url: &str) -> anyhow::Result<JwkSet> {
    let response = http.get(url).send().await?.error_for_status()?;
    Ok(response.json::<JwkSet>().await?)
}

pub fn allowed_hub_jwt_algorithms() -> Vec<Algorithm> {
    vec![
        Algorithm::RS256,
        Algorithm::RS384,
        Algorithm::RS512,
        Algorithm::PS256,
        Algorithm::PS384,
        Algorithm::PS512,
        Algorithm::ES256,
        Algorithm::ES384,
        Algorithm::EdDSA,
    ]
}

pub async fn authorization_server_jwks_from_signing_key(
    catalog: &HubCatalog,
    authorization_server: &ResourceAuthorizationServer,
) -> anyhow::Result<JwkSet> {
    access_token_signing_key(catalog, authorization_server)
        .await?
        .jwks()
}

/// The hosted authorization server's Ed25519 access token key. Its `kid` is the RFC
/// 7638 thumbprint of the public key, which the configuration repeats as
/// `accessTokenKeyId`.
pub struct AccessTokenSigningKey {
    encoding: EncodingKey,
    public: veoveo_hub_sdk::registration::Ed25519Jwk,
}

impl AccessTokenSigningKey {
    /// Admit a base64 Ed25519 PKCS#8 key.
    pub fn from_base64(value: &str) -> anyhow::Result<Self> {
        let der = BASE64_STANDARD
            .decode(value.trim())
            .context("the access token signing key must be base64-encoded Ed25519 PKCS#8 DER")?;
        let pair = veoveo_hub_sdk::registration::statement::ServerKeyPair::from_pkcs8_der(&der)
            .map_err(|_| {
                anyhow::anyhow!("the access token signing key is not an Ed25519 PKCS#8 key")
            })?;
        Ok(Self {
            encoding: EncodingKey::from_ed_der(&der),
            public: veoveo_hub_sdk::registration::Ed25519Jwk::new(*pair.public_key()),
        })
    }

    pub fn key_id(&self) -> String {
        self.public.kid().as_str().to_owned()
    }

    /// The JOSE header of an RFC 9068 access token: `typ` `at+jwt` (§2.1), `alg`
    /// `EdDSA` and the key's thumbprint as `kid`.
    pub fn header(&self) -> Header {
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(veoveo_hub_sdk::ACCESS_TOKEN_TYPE.to_owned());
        header.kid = Some(self.key_id());
        header
    }

    pub fn encoding_key(&self) -> &EncodingKey {
        &self.encoding
    }

    pub fn jwks(&self) -> anyhow::Result<JwkSet> {
        let keys = veoveo_hub_sdk::registration::Ed25519JwkSet::new(vec![self.public])?;
        Ok(serde_json::from_value(serde_json::to_value(keys)?)?)
    }
}

pub async fn access_token_signing_key(
    catalog: &HubCatalog,
    authorization_server: &ResourceAuthorizationServer,
) -> anyhow::Result<AccessTokenSigningKey> {
    let value = HubSecretResolver::new()
        .resolve_string(
            catalog,
            authorization_server
                .access_token_signing_key
                .as_ref()
                .context("external authorization server has no local signing key")?,
            SecretPurpose::JwksPrivateKey,
        )
        .await?;
    let key = AccessTokenSigningKey::from_base64(value.expose_secret())?;
    anyhow::ensure!(
        authorization_server
            .access_token_key_id
            .as_ref()
            .context("hosted authorization server requires accessTokenKeyId")?
            .as_str()
            == key.key_id(),
        "accessTokenKeyId of authorization server `{}` must be {}, the RFC 7638 thumbprint of its signing key",
        authorization_server.id,
        key.key_id()
    );
    Ok(key)
}
