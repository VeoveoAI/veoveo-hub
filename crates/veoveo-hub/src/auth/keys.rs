//! The JWK Sets the Hub verifies with. ML-DSA-87 keys, RFC 9964 `AKP` JWKs, verify
//! through core's `veoveo-jose`; an outside identity provider's RSA and EC keys verify
//! through jsonwebtoken. Both kinds may share one set.
use std::{collections::BTreeMap, fmt};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned};
use veoveo_hub_sdk::registration::MlDsa87Jwk;
use veoveo_jose::{JoseError, Jws, Validation, VerifyingKey};

use super::support::AuthError;

/// An RFC 7517 JWK Set: its ML-DSA-87 keys by `kid`, and every other key as
/// jsonwebtoken reads it.
#[derive(Clone, Default)]
pub struct JwkSet {
    ml_dsa: BTreeMap<String, (MlDsa87Jwk, VerifyingKey)>,
    other: jsonwebtoken::jwk::JwkSet,
}

impl JwkSet {
    /// A set of ML-DSA-87 keys.
    pub fn ml_dsa(keys: impl IntoIterator<Item = MlDsa87Jwk>) -> Result<Self, AuthError> {
        let mut set = Self::default();
        for jwk in keys {
            set.insert(jwk)?;
        }
        Ok(set)
    }

    fn insert(&mut self, jwk: MlDsa87Jwk) -> Result<(), AuthError> {
        let key = VerifyingKey::new(jwk.key().as_bytes()).map_err(AuthError::Jose)?;
        self.ml_dsa
            .insert(jwk.kid().as_str().to_owned(), (jwk, key));
        Ok(())
    }

    /// The ML-DSA-87 key named `kid`.
    pub(super) fn verifying_key(&self, kid: &str) -> Option<&VerifyingKey> {
        self.ml_dsa.get(kid).map(|(_, key)| key)
    }

    /// The RSA or EC key named `kid`.
    pub fn find(&self, kid: &str) -> Option<&jsonwebtoken::jwk::Jwk> {
        self.other.find(kid)
    }

    pub fn is_empty(&self) -> bool {
        self.ml_dsa.is_empty() && self.other.keys.is_empty()
    }
}

impl From<jsonwebtoken::jwk::JwkSet> for JwkSet {
    /// An outside provider's set, with no ML-DSA-87 key.
    fn from(other: jsonwebtoken::jwk::JwkSet) -> Self {
        Self {
            ml_dsa: BTreeMap::new(),
            other,
        }
    }
}

impl fmt::Debug for JwkSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwkSet")
            .field("ml_dsa", &self.ml_dsa.keys().collect::<Vec<_>>())
            .field("other", &self.other)
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct Wire<T> {
    keys: Vec<T>,
}

impl Serialize for JwkSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut keys = Vec::with_capacity(self.ml_dsa.len() + self.other.keys.len());
        for (jwk, _) in self.ml_dsa.values() {
            keys.push(serde_json::to_value(jwk).map_err(serde::ser::Error::custom)?);
        }
        for jwk in &self.other.keys {
            keys.push(serde_json::to_value(jwk).map_err(serde::ser::Error::custom)?);
        }
        Wire { keys }.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for JwkSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = Wire::<serde_json::Value>::deserialize(deserializer)?;
        let mut set = Self::default();
        for key in wire.keys {
            if key.get("kty").and_then(serde_json::Value::as_str) == Some("AKP") {
                let jwk = serde_json::from_value(key).map_err(serde::de::Error::custom)?;
                set.insert(jwk).map_err(serde::de::Error::custom)?;
            } else {
                set.other
                    .keys
                    .push(serde_json::from_value(key).map_err(serde::de::Error::custom)?);
            }
        }
        Ok(set)
    }
}

/// The claims of a compact JWS read without verifying it, whatever its algorithm: only
/// to choose what verifies it next.
pub fn unverified_claims<T: DeserializeOwned>(token: &str) -> Option<T> {
    let mut parts = token.split('.');
    let (Some(_), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

/// The JOSE header members read before a token's signature, to choose its verifier.
#[derive(Deserialize)]
pub(super) struct TokenHeader {
    pub alg: String,
    #[serde(default)]
    pub typ: Option<String>,
    #[serde(default)]
    pub kid: Option<String>,
}

impl TokenHeader {
    pub fn read(token: &str) -> Result<Self, AuthError> {
        let header = token
            .split('.')
            .next()
            .and_then(|header| URL_SAFE_NO_PAD.decode(header).ok())
            .ok_or(AuthError::Jose(JoseError::Malformed))?;
        serde_json::from_slice(&header).map_err(|_| AuthError::Jose(JoseError::Malformed))
    }

    /// Whether the token is signed with ML-DSA-87.
    pub fn is_ml_dsa(&self) -> bool {
        self.alg == veoveo_jose::ALGORITHM
    }
}

/// The claims of an ML-DSA-87 token signed by the key `kid` names in `keys`, issued by
/// `issuer` to `audience` and holding every `required` claim. Its `exp` and `nbf` are
/// checked here with `leeway` seconds, as jsonwebtoken checks the other algorithms. The
/// claims are read from the signed bytes, so `T` sees a repeated member.
pub(super) fn verify_ml_dsa<T: DeserializeOwned>(
    token: &str,
    keys: &JwkSet,
    kid: Option<&str>,
    issuer: &str,
    audience: &str,
    required: &[&'static str],
    leeway: i64,
) -> Result<T, AuthError> {
    let kid = kid.ok_or(AuthError::MissingKeyId)?;
    let key = keys
        .verifying_key(kid)
        .ok_or_else(|| AuthError::UnknownKeyId(kid.to_owned()))?;
    let payload = Jws::parse(token)
        .and_then(|jws| jws.verify(key))
        .map_err(AuthError::Jose)?;
    let claims: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&payload).map_err(|_| AuthError::Jose(JoseError::Claims))?;
    Validation {
        issuer: Some(issuer),
        audience: Some(audience),
        required,
        now: None,
    }
    .check(&claims)
    .map_err(AuthError::Jose)?;
    let now = Utc::now().timestamp();
    let time = |claim: &'static str| match claims.get(claim) {
        None => Ok(None),
        Some(value) => value
            .as_i64()
            .map(Some)
            .ok_or(AuthError::Jose(JoseError::Claim(claim))),
    };
    if time("exp")?.is_some_and(|exp| exp < now - leeway) {
        return Err(AuthError::Expired);
    }
    if time("nbf")?.is_some_and(|nbf| nbf > now + leeway) {
        return Err(AuthError::NotYetValid);
    }
    serde_json::from_slice(&payload).map_err(|_| AuthError::Jose(JoseError::Claims))
}

#[cfg(test)]
mod tests {
    use super::*;
    use veoveo_hub_sdk::registration::ServerPublicKey;
    use veoveo_jose::SigningKey;

    fn jwk(key: &SigningKey) -> MlDsa87Jwk {
        MlDsa87Jwk::new(ServerPublicKey::from_bytes(key.public_key()).unwrap())
    }

    #[test]
    fn a_set_holds_ml_dsa_and_outside_keys_side_by_side() {
        let (key, _) = SigningKey::generate().unwrap();
        let rsa = serde_json::json!({
            "kty": "RSA", "kid": "entra-1", "alg": "RS256", "use": "sig",
            "n": "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw",
            "e": "AQAB"
        });
        let set: JwkSet = serde_json::from_value(serde_json::json!({
            "keys": [serde_json::to_value(jwk(&key)).unwrap(), rsa]
        }))
        .unwrap();
        assert!(set.verifying_key(key.key_id()).is_some());
        assert!(set.find("entra-1").is_some());
        assert!(set.find(key.key_id()).is_none());
        let wire = serde_json::to_value(&set).unwrap();
        assert_eq!(wire["keys"][0]["kty"], "AKP");
        assert_eq!(wire["keys"][1]["kid"], "entra-1");
        // An `AKP` key not named by its thumbprint is refused, not ignored.
        let mut named = serde_json::to_value(jwk(&key)).unwrap();
        named["kid"] = "key-1".into();
        assert!(serde_json::from_value::<JwkSet>(serde_json::json!({"keys": [named]})).is_err());
    }

    #[test]
    fn ml_dsa_tokens_verify_with_their_key_issuer_audience_and_times() {
        let (key, _) = SigningKey::generate().unwrap();
        let keys = JwkSet::ml_dsa([jwk(&key)]).unwrap();
        let now = Utc::now().timestamp();
        let claims = |exp: i64, nbf: i64| serde_json::json!({"iss": "https://hub.test/oauth", "aud": "https://hub.test/mcp/x", "sub": "s", "exp": exp, "nbf": nbf});
        let verify = |token: &str, leeway: i64| {
            let header = TokenHeader::read(token).unwrap();
            assert!(header.is_ml_dsa());
            verify_ml_dsa::<serde_json::Value>(
                token,
                &keys,
                header.kid.as_deref(),
                "https://hub.test/oauth",
                "https://hub.test/mcp/x",
                &["exp", "iss", "aud", "sub"],
                leeway,
            )
        };
        let token = key.sign(Some("at+jwt"), &claims(now + 60, now)).unwrap();
        assert_eq!(verify(&token, 0).unwrap()["sub"], "s");
        let expired = key
            .sign(Some("at+jwt"), &claims(now - 30, now - 90))
            .unwrap();
        assert!(matches!(verify(&expired, 0), Err(AuthError::Expired)));
        assert!(verify(&expired, 60).is_ok());
        let early = key
            .sign(Some("at+jwt"), &claims(now + 120, now + 30))
            .unwrap();
        assert!(matches!(verify(&early, 0), Err(AuthError::NotYetValid)));
        let (other, _) = SigningKey::generate().unwrap();
        let foreign = other.sign(Some("at+jwt"), &claims(now + 60, now)).unwrap();
        assert!(matches!(
            verify(&foreign, 0),
            Err(AuthError::UnknownKeyId(_))
        ));
    }
}
