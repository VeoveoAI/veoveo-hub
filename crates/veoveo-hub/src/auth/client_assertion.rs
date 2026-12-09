use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use veoveo_hub_sdk::{JwtId, OAuthClientId};

use super::{
    claims::ClientAssertionClaims,
    config::ClientAssertionConfig,
    keys::{JwkSet, TokenHeader, verify_ml_dsa},
    support::{AuthError, unix_timestamp},
    verified::VerifiedClientAssertion,
};

/// The clock skew a client assertion's `exp` and `nbf` tolerate.
const ASSERTION_LEEWAY_SECONDS: i64 = 60;

/// The client an RFC 7523 client assertion names in `sub` (§3 item 2), read without
/// verification so that a token request may omit `client_id` (RFC 7521 §4.2). The
/// verifier then checks the assertion against that client's keys, and requires `iss`
/// and `sub` to name it.
pub fn asserted_client(assertion: &str) -> Option<OAuthClientId> {
    #[derive(serde::Deserialize)]
    struct Subject {
        sub: String,
    }
    let mut segments = assertion.split('.');
    let (Some(_), Some(payload), Some(_), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return None;
    };
    let payload = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let subject: Subject = serde_json::from_slice(&payload).ok()?;
    OAuthClientId::parse(subject.sub).ok()
}

/// Verifies RFC 7523 client assertions, which the hosted authorization server accepts
/// only in ML-DSA-87 from a key of the client's JWK Set.
#[derive(Debug, Clone)]
pub struct ClientAssertionVerifier {
    config: ClientAssertionConfig,
    jwks: JwkSet,
}

impl ClientAssertionVerifier {
    pub fn new(config: ClientAssertionConfig, jwks: impl Into<JwkSet>) -> Self {
        Self {
            config,
            jwks: jwks.into(),
        }
    }

    pub fn verify(&self, assertion: &str) -> Result<VerifiedClientAssertion, AuthError> {
        if assertion.is_empty() || assertion.chars().any(char::is_whitespace) {
            return Err(AuthError::InvalidClientAssertion);
        }
        let header = TokenHeader::read(assertion)?;
        if !header.is_ml_dsa() {
            return Err(AuthError::UnsupportedClientAssertionAlgorithm(header.alg));
        }
        let claims: ClientAssertionClaims = verify_ml_dsa(
            assertion,
            &self.jwks,
            header.kid.as_deref(),
            self.config.client_id.as_str(),
            &self.config.audience,
            &["exp", "iss", "aud", "sub", "jti"],
            ASSERTION_LEEWAY_SECONDS,
        )?;
        if claims.sub != self.config.client_id.as_str() {
            return Err(AuthError::ClientAssertionSubjectMismatch);
        }
        Ok(VerifiedClientAssertion {
            client_id: self.config.client_id.clone(),
            jwt_id: JwtId::parse(claims.jti).map_err(AuthError::Claim)?,
            expires_at: unix_timestamp(claims.exp, "exp")?,
        })
    }
}
