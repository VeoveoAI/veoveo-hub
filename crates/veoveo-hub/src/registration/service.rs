//! Admission of RFC 7591 registrations and RFC 7592 reads, updates and removals, in
//! the order the registration protocol prescribes.

use std::{sync::Arc, time::Duration};

use crate::audit::RegistrationActivity;
use crate::contract::SecretPurpose;
use anyhow::Context;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use veoveo_hub_sdk::registration::{
    AccessTokenTrust, AppOrigin, ClientInformation, ClientMetadata, ClientRegistrationRequest,
    ClientUpdateRequest, DatabaseGrant, DatabaseIdentifier, DatabaseUrl, MlDsa87Jwk, MlDsa87JwkSet,
    PublicBase, RegistrationAccessToken, RegistrationErrorCode, ResourceIndicator,
    SoftwareStatement, StorageBinding, statement::verify_statement,
};
use veoveo_hub_sdk::{HubInternalSigningKey, TokenIssuer};
use veoveo_store::{LoginName, ServerSchema};
use veoveo_types::{DeploymentId, OAuthClientId, Sha256Digest};

use super::{
    RegistrationError,
    store::{EndedRegistration, NewRegistration, Pin, RegistrationStore, StoredRegistration},
    watch::LiveRegistrations,
};
use crate::data_environment::{self, DatabaseName};
use crate::{HubCatalogHandle, HubSecretResolver};

/// The database a registered server reaches, as its registration grant names it.
/// Servers and the Hub may reach the same database at different addresses.
#[derive(Debug, Clone)]
pub struct ServerDatabase {
    pub url: DatabaseUrl,
}

impl ServerDatabase {
    /// The URL of another database at the same address and with the same settings.
    fn in_database(&self, database: &DatabaseName) -> anyhow::Result<DatabaseUrl> {
        let mut url = self.url.as_url().clone();
        url.set_path(database.as_str());
        DatabaseUrl::new(url).context("the data environment's database URL is invalid")
    }
}

/// The path of the Hub issuer's JWK Set, below the issuer's origin.
pub(super) const JWKS_PATH: &str = "/jwks.json";

/// The Hub's identity as an authorization server.
#[derive(Debug, Clone)]
pub struct RegistrationIdentity {
    /// The issuer URL the RFC 8414 metadata announces and forwarded tokens carry.
    pub issuer: TokenIssuer,
    /// The key that signs forwarded access tokens.
    pub signing_key: HubInternalSigningKey,
    /// A public key published beside the signing key's and never used to sign: the
    /// next key before a rotation, or the previous one until its tokens expire.
    pub verification_key: Option<MlDsa87Jwk>,
}

impl RegistrationIdentity {
    /// The keys servers verify forwarded tokens with: the signing key's public half
    /// first, then the verification key. Each `kid` is an RFC 7638 thumbprint.
    pub fn access_token_keys(&self) -> anyhow::Result<MlDsa87JwkSet> {
        let signing = self.signing_key.verification_key();
        let mut keys = vec![signing.clone()];
        if let Some(verification) = self.verification_key.clone() {
            anyhow::ensure!(
                verification.kid() != signing.kid(),
                "the forwarded token verification key must differ from the signing key"
            );
            keys.push(verification);
        }
        Ok(MlDsa87JwkSet::new(keys)?)
    }
}

#[derive(Clone)]
pub struct RegistrationService {
    pub(super) inner: Arc<Inner>,
}

pub(super) struct Inner {
    pub(super) store: RegistrationStore,
    pub(super) catalog: HubCatalogHandle,
    pub(super) issuer: TokenIssuer,
    pub(super) registration_endpoint: url::Url,
    pub(super) jwks_uri: url::Url,
    pub(super) access_token_keys: MlDsa87JwkSet,
    pub(super) database: ServerDatabase,
    /// How long a registration may go without a live kernel instance of its login.
    pub(super) grace: Duration,
    pub(super) live: parking_lot::RwLock<LiveRegistrations>,
    /// The issuer's origin, under which an instance's public routes are served.
    pub(super) public_origin: String,
    /// The installation's Apps origins, without which no server has an app origin.
    pub(super) app_origins: Option<crate::apps::AppOrigins>,
    pub(super) content_origin: Option<veoveo_hub_sdk::registration::ContentOrigin>,
}

/// The path segment under the issuer's origin that holds instances' public routes:
/// `/instances/{deployment}/{slug}/...`.
pub const INSTANCES_PATH: &str = "instances";

/// A request's bearer credential, as the endpoint received it.
pub enum Bearer<'a> {
    Missing,
    Presented(&'a str),
}

/// What an RFC 7591 initial access token authorizes.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RegistrationAuthority {
    /// The installation's registration secret: any slug, under the key its namespace
    /// is pinned to.
    Namespace,
    /// An instance's registration token: every registration of the instance's
    /// deployment into its database, each replacing the previous one.
    Instance {
        deployment: DeploymentId,
        database: DatabaseName,
        launch: uuid::Uuid,
    },
}

/// An instance the Hub serves from its own sandbox: the deployment its server
/// registers, and the registration token it presents as its initial access token.
pub struct NewInstance {
    pub deployment: DeploymentId,
    pub registration_token: SecretString,
}

/// Create an instance that serves `branch` of the Lore repository `repository` and
/// whose server registers into `database`, with a random registration token: the
/// installation database, or a data environment's database that
/// [`crate::data_environment::ensure_database`] created. Only the token's digest is
/// stored; the token stays valid while the instance exists and until
/// [`reissue_token`] replaces it.
pub async fn create_instance(
    store: &veoveo_store::PlatformStore,
    repository: &str,
    database: &DatabaseName,
    branch: &crate::execution::BranchName,
) -> anyhow::Result<NewInstance> {
    create(store, repository, database, branch, None).await
}

/// [`create_instance`] for the runner of a link at the top level of `branch`'s revision,
/// which serves the branch of the linked repository that the link tracks.
pub async fn create_runner(
    store: &veoveo_store::PlatformStore,
    repository: &str,
    database: &DatabaseName,
    branch: &crate::execution::BranchName,
    link: &crate::factory::Link,
) -> anyhow::Result<NewInstance> {
    create(store, repository, database, branch, Some(link)).await
}

async fn create(
    store: &veoveo_store::PlatformStore,
    repository: &str,
    database: &DatabaseName,
    branch: &crate::execution::BranchName,
    runner: Option<&crate::factory::Link>,
) -> anyhow::Result<NewInstance> {
    let deployment = DeploymentId::new();
    let registration_token = random_token()?;
    RegistrationStore::new(store.clone())
        .create_instance(
            deployment,
            &digest(registration_token.expose_secret()),
            repository,
            database,
            branch,
            Utc::now(),
            runner,
        )
        .await?;
    Ok(NewInstance {
        deployment,
        registration_token,
    })
}

/// Give the instance of `deployment` a new random registration token, which replaces
/// its previous one: that token authorizes nothing more. Registrations made with it
/// stay.
pub async fn reissue_token(
    store: &veoveo_store::PlatformStore,
    deployment: DeploymentId,
) -> anyhow::Result<SecretString> {
    let registration_token = random_token()?;
    RegistrationStore::new(store.clone())
        .reissue_token(deployment, &digest(registration_token.expose_secret()))
        .await?;
    Ok(registration_token)
}

/// Remove the instance of `deployment`: its registrations end, their logins are
/// dropped and its registration token authorizes nothing more. Returns the database its
/// server registered into, which [`crate::data_environment::drop_database_if_unused`]
/// may then drop, or none when no instance has the deployment.
pub async fn remove_instance(
    store: &veoveo_store::PlatformStore,
    deployment: DeploymentId,
) -> anyhow::Result<Option<DatabaseName>> {
    let Some((database, ended)) = RegistrationStore::new(store.clone())
        .remove_instance(deployment)
        .await?
    else {
        return Ok(None);
    };
    for registration in ended {
        tracing::info!(
            server = %registration.server,
            client_id = %registration.client_id,
            login = %registration.login,
            %deployment,
            "instance removed with its registration"
        );
    }
    Ok(Some(database))
}

impl RegistrationService {
    pub fn new(
        store: veoveo_store::PlatformStore,
        catalog: HubCatalogHandle,
        identity: RegistrationIdentity,
        database: ServerDatabase,
        grace: Duration,
        app_origins: Option<crate::apps::AppOrigins>,
    ) -> anyhow::Result<Self> {
        veoveo_hub_sdk::registration::issuer_url(&identity.issuer)
            .context("the Hub issuer must be an https URL, or http on a local host")?;
        let issuer_url = url::Url::parse(identity.issuer.as_str())?;
        let public_origin = issuer_url.origin().ascii_serialization();
        let mut registration_endpoint = issuer_url.clone();
        registration_endpoint.set_path("/oauth/register");
        let mut jwks_uri = issuer_url;
        jwks_uri.set_path(JWKS_PATH);
        let access_token_keys = identity.access_token_keys()?;
        Ok(Self {
            inner: Arc::new(Inner {
                store: RegistrationStore::new(store),
                catalog,
                issuer: identity.issuer,
                registration_endpoint,
                jwks_uri,
                access_token_keys,
                database,
                grace,
                live: parking_lot::RwLock::new(LiveRegistrations::default()),
                public_origin,
                app_origins,
                content_origin: None,
            }),
        })
    }

    /// The installation's content domain, which the response names to a server that declares
    /// content links. The service takes it before it is shared.
    pub fn with_content_origin(
        mut self,
        origin: Option<veoveo_hub_sdk::registration::ContentOrigin>,
    ) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("the content origin is set before the service is shared")
            .content_origin = origin;
        self
    }

    pub fn issuer(&self) -> &TokenIssuer {
        &self.inner.issuer
    }

    /// The RFC 7591 registration endpoint.
    pub fn registration_endpoint(&self) -> &url::Url {
        &self.inner.registration_endpoint
    }

    /// The token endpoint where registered servers exchange tokens (RFC 8693).
    pub fn token_endpoint(&self) -> url::Url {
        let mut endpoint = self.inner.registration_endpoint.clone();
        endpoint.set_path("/oauth/token");
        endpoint
    }

    /// The RFC 8414 `jwks_uri` of the Hub's issuer, which publishes
    /// [`Self::access_token_keys`].
    pub fn jwks_uri(&self) -> &url::Url {
        &self.inner.jwks_uri
    }

    /// The public keys that verify forwarded access tokens, which every registration
    /// response names in `veoveo_access_tokens`. Each `kid` is the key's RFC 7638
    /// thumbprint, and no private member is present.
    pub fn access_token_keys(&self) -> &MlDsa87JwkSet {
        &self.inner.access_token_keys
    }

    /// The RFC 7592 client configuration endpoint of one registration.
    pub fn registration_client_uri(&self, client_id: &OAuthClientId) -> url::Url {
        let mut uri = self.inner.registration_endpoint.clone();
        uri.path_segments_mut()
            .expect("the registration endpoint is a hierarchical URL")
            .push(client_id.as_str());
        uri
    }

    /// RFC 7591 §3: register a server presenting an instance's registration token or
    /// the installation's registration secret as its initial access token. The response
    /// grants a new PostgreSQL login in the server's group role and the server's logical
    /// schema, in the instance's database or the installation database.
    pub async fn register(
        &self,
        bearer: Bearer<'_>,
        body: &[u8],
    ) -> Result<ClientInformation, RegistrationError> {
        let authority = self.registration_authority(bearer).await?;
        let request: ClientRegistrationRequest = decode(body)?;
        request.metadata.check().map_err(invalid_metadata)?;
        self.surfaces(&request.metadata)?;
        let now = Utc::now();
        let slug = request.metadata.slug().clone();
        if slug.as_str() == crate::store::SCHEMA {
            return Err(RegistrationError::rejected(
                RegistrationErrorCode::InvalidClientMetadata,
                "software_id `hub` names the Hub's own schema; choose another slug",
            ));
        }
        if slug.as_str() == crate::apps::SANDBOX_SLUG {
            return Err(RegistrationError::rejected(
                RegistrationErrorCode::InvalidClientMetadata,
                "software_id `sandbox` names the origin of the Hub's Apps sandbox proxy; choose another slug",
            ));
        }
        let schema = ServerSchema::new(&slug).map_err(|error| {
            RegistrationError::rejected(
                RegistrationErrorCode::InvalidClientMetadata,
                format!("software_id cannot name a database schema: {error}"),
            )
        })?;
        let pinned = match &authority {
            RegistrationAuthority::Namespace => self.inner.store.claim(&slug).await?,
            RegistrationAuthority::Instance { deployment, .. } => {
                if request.metadata.registration.deployment != *deployment {
                    return Err(RegistrationError::rejected(
                        RegistrationErrorCode::InvalidClientMetadata,
                        format!(
                            "the instance token registers deployment {deployment}; the metadata names {}",
                            request.metadata.registration.deployment
                        ),
                    ));
                }
                if self
                    .inner
                    .store
                    .served_elsewhere(&slug, *deployment)
                    .await?
                {
                    return Err(RegistrationError::rejected(
                        RegistrationErrorCode::InvalidClientMetadata,
                        format!(
                            "the slug {slug} is served by another repository's server; give \
                             this repository's server a slug of its own"
                        ),
                    ));
                }
                None
            }
        };
        verify(
            &request.software_statement,
            &request.metadata,
            pinned.as_deref(),
            &self.inner.registration_endpoint,
            now,
        )?;
        let client_id = new_client_id(&slug)?;
        let login = registration_login(&schema, &client_id)?;
        let password = random_token()?;
        let token = random_token()?;
        let registration = NewRegistration {
            client_id: &client_id,
            metadata: &request.metadata,
            software_statement: &request.software_statement,
            token_digest: &digest(token.expose_secret()),
            login: &login,
            password: &password,
            now,
        };
        let mut url = self.inner.database.url.clone();
        match authority {
            RegistrationAuthority::Namespace => {
                let (pin, replaced) = self.inner.store.register(registration).await?;
                match pin {
                    Pin::Foreign => {
                        return Err(RegistrationError::rejected(
                            RegistrationErrorCode::UnapprovedSoftwareStatement,
                            "the namespace is pinned to another key",
                        ));
                    }
                    Pin::Claimed | Pin::Held => {}
                }
                for replaced in replaced {
                    self.ended(&replaced, RegistrationActivity::Replace);
                    self.reload(&replaced.client_id).await?;
                }
            }
            RegistrationAuthority::Instance {
                database, launch, ..
            } => {
                let environment =
                    (!data_environment::is_installation(self.inner.store.platform(), &database))
                        .then_some(database);
                if let Some(environment) = &environment {
                    url = self.inner.database.in_database(environment)?;
                }
                for replaced in self
                    .inner
                    .store
                    .register_instance(registration, environment.as_ref(), launch)
                    .await?
                    .ok_or(RegistrationError::Unauthorized { token_sent: true })?
                {
                    self.ended(&replaced, RegistrationActivity::Replace);
                    self.reload(&replaced.client_id).await?;
                }
                if !self
                    .inner
                    .store
                    .served(request.metadata.registration.deployment, launch, &client_id)
                    .await?
                {
                    return Err(RegistrationError::Unauthorized { token_sent: true });
                }
            }
        }
        self.reload(&client_id).await?;
        tracing::info!(server = %slug, client_id = %client_id, %login, "server registered");
        let database = DatabaseGrant {
            binding: StorageBinding::SharedLogicalSchema {
                server: slug.clone(),
            },
            url,
            username: DatabaseIdentifier::new(login.as_str())
                .context("the login is a PostgreSQL role name")?,
            password,
        };
        self.information(
            client_id,
            now,
            RegistrationAccessToken::new(token.expose_secret()),
            request.metadata,
            request.software_statement,
            Some(database),
        )
    }

    /// RFC 7592 §2.1: read a registration with its registration access token.
    pub async fn read(
        &self,
        client_id: &str,
        bearer: Bearer<'_>,
    ) -> Result<ClientInformation, RegistrationError> {
        let (registration, token) = self.authenticate(client_id, bearer).await?;
        // A server resumes its saved registration by reading it.
        if registration.branch.is_some() {
            let launch = registration
                .launch_id
                .ok_or(RegistrationError::Unauthorized { token_sent: true })?;
            if !self
                .inner
                .store
                .served(
                    registration.metadata.registration.deployment,
                    launch,
                    &registration.client_id,
                )
                .await?
            {
                return Err(RegistrationError::Unauthorized { token_sent: true });
            }
        }
        self.information(
            registration.client_id,
            registration.issued_at,
            RegistrationAccessToken::new(token),
            registration.metadata,
            registration.software_statement,
            None,
        )
    }

    /// RFC 7592 §2.2: replace the registered metadata, which keeps the registration's
    /// deployment and slug, and with them its login. The software statement is verified
    /// against the key the slug's namespace is pinned to, or for an instance against
    /// the key the metadata presents. Changed metadata replaces the registration's and
    /// its deployment's; an unchanged update writes nothing.
    pub async fn update(
        &self,
        client_id: &str,
        bearer: Bearer<'_>,
        body: &[u8],
    ) -> Result<ClientInformation, RegistrationError> {
        let (registration, token) = self.authenticate(client_id, bearer).await?;
        let request: ClientUpdateRequest = decode(body)?;
        if request.client_id != registration.client_id {
            return Err(RegistrationError::rejected(
                RegistrationErrorCode::InvalidClientMetadata,
                "client_id differs from the client configuration endpoint",
            ));
        }
        request.metadata.check().map_err(invalid_metadata)?;
        self.surfaces(&request.metadata)?;
        let deployment = registration.metadata.registration.deployment;
        if request.metadata.registration.deployment != deployment {
            return Err(RegistrationError::rejected(
                RegistrationErrorCode::InvalidClientMetadata,
                format!(
                    "the registration belongs to deployment {deployment}; register again for another"
                ),
            ));
        }
        let slug = registration.metadata.slug();
        if request.metadata.slug() != slug {
            return Err(RegistrationError::rejected(
                RegistrationErrorCode::InvalidClientMetadata,
                format!(
                    "the registration's login belongs to `{slug}`; register again for another slug"
                ),
            ));
        }
        let now = Utc::now();
        let audience = self.registration_client_uri(&registration.client_id);
        let pinned = if self.inner.store.is_instance(deployment).await? {
            None
        } else {
            Some(
                self.inner
                    .store
                    .claim(slug)
                    .await?
                    .unwrap_or_else(|| registration.metadata.key().thumbprint().to_string()),
            )
        };
        verify(
            &request.software_statement,
            &request.metadata,
            pinned.as_deref(),
            &audience,
            now,
        )?;
        if request.metadata != registration.metadata {
            self.inner
                .store
                .update(
                    &registration.client_id,
                    &request.metadata,
                    &request.software_statement,
                    now,
                )
                .await?;
            self.reload(&registration.client_id).await?;
        }
        self.information(
            registration.client_id,
            registration.issued_at,
            RegistrationAccessToken::new(token),
            request.metadata,
            request.software_statement,
            None,
        )
    }

    /// RFC 7592 §2.3: remove a registration and drop its login.
    pub async fn delete(
        &self,
        client_id: &str,
        bearer: Bearer<'_>,
    ) -> Result<(), RegistrationError> {
        let (registration, _) = self.authenticate(client_id, bearer).await?;
        if let Some(ended) = self.inner.store.deregister(&registration.client_id).await? {
            self.ended(&ended, RegistrationActivity::Deregister);
        }
        self.reload(&registration.client_id).await?;
        Ok(())
    }

    /// Log an ended registration after its domain and audit transaction committed.
    pub(super) fn ended(&self, registration: &EndedRegistration, activity: RegistrationActivity) {
        tracing::info!(
            server = %registration.server,
            client_id = %registration.client_id,
            login = %registration.login,
            ?activity,
            "server registration ended"
        );
    }

    /// The authority of an initial access token: an instance's registration token is
    /// found by its digest first, and any other token must be the installation's
    /// registration secret.
    async fn registration_authority(
        &self,
        bearer: Bearer<'_>,
    ) -> Result<RegistrationAuthority, RegistrationError> {
        let Bearer::Presented(presented) = bearer else {
            return Err(RegistrationError::Unauthorized { token_sent: false });
        };
        if let Some((deployment, database, launch)) =
            self.inner.store.instance(&digest(presented)).await?
        {
            return Ok(RegistrationAuthority::Instance {
                deployment,
                database,
                launch,
            });
        }
        self.check_initial_access_token(presented).await?;
        Ok(RegistrationAuthority::Namespace)
    }

    async fn check_initial_access_token(&self, presented: &str) -> Result<(), RegistrationError> {
        let catalog = self.inner.catalog.current();
        let Some(settings) = catalog.control_plane().registration.as_ref() else {
            tracing::warn!(
                "server registration refused: the installation configures no registration secret"
            );
            return Err(RegistrationError::Unauthorized { token_sent: true });
        };
        let secret = HubSecretResolver::new()
            .resolve_string(
                &catalog,
                &settings.secret,
                SecretPurpose::RegistrationSecret,
            )
            .await
            .context("resolve the registration secret")?;
        if digest(presented) != digest(secret.expose_secret()) {
            return Err(RegistrationError::Unauthorized { token_sent: true });
        }
        Ok(())
    }

    /// RFC 7592 §3: the registration access token authorizes its own registration
    /// while the registration exists.
    async fn authenticate(
        &self,
        client_id: &str,
        bearer: Bearer<'_>,
    ) -> Result<(StoredRegistration, String), RegistrationError> {
        let Bearer::Presented(presented) = bearer else {
            return Err(RegistrationError::Unauthorized { token_sent: false });
        };
        let unauthorized = RegistrationError::Unauthorized { token_sent: true };
        let Ok(client_id) = OAuthClientId::parse(client_id) else {
            return Err(unauthorized);
        };
        let Some(registration) = self.inner.store.registration(&client_id).await? else {
            return Err(unauthorized);
        };
        if registration.token_digest != digest(presented) {
            return Err(unauthorized);
        }
        Ok((registration, presented.to_owned()))
    }

    fn information(
        &self,
        client_id: OAuthClientId,
        issued_at: DateTime<Utc>,
        token: RegistrationAccessToken,
        metadata: ClientMetadata,
        software_statement: SoftwareStatement,
        database: Option<DatabaseGrant>,
    ) -> Result<ClientInformation, RegistrationError> {
        let (public_base, app_origin) = self.surfaces(&metadata)?;
        let content_origin = metadata
            .registration
            .surfaces
            .as_ref()
            .and_then(|surfaces| surfaces.content.as_ref())
            .and_then(|content| content.links.as_ref())
            .and(self.inner.content_origin.clone());
        let information = ClientInformation {
            registration_client_uri: self.registration_client_uri(&client_id),
            client_id,
            client_id_issued_at: issued_at,
            registration_access_token: token,
            access_tokens: AccessTokenTrust {
                deployment: metadata.registration.deployment,
                issuer: self.inner.issuer.clone(),
                jwks: self.inner.access_token_keys.clone(),
                resource: ResourceIndicator::from(&metadata.registration.endpoint),
            },
            metadata,
            software_statement,
            database,
            public_base,
            app_origin,
            content_origin,
        };
        information
            .check()
            .context("the Hub built an invalid registration response")?;
        Ok(information)
    }

    /// Where the Hub serves the surfaces `metadata` declares: its instance's public base,
    /// `{issuer origin}/instances/{deployment}/{slug}`, when it declares a public route,
    /// and its app origin when it declares one, which needs the installation's Apps
    /// origins and a slug that is a DNS label.
    fn surfaces(
        &self,
        metadata: &ClientMetadata,
    ) -> Result<(Option<PublicBase>, Option<AppOrigin>), RegistrationError> {
        let Some(surfaces) = &metadata.registration.surfaces else {
            return Ok((None, None));
        };
        let slug = metadata.slug();
        let public_base = if surfaces.public_routes.is_empty() {
            None
        } else {
            let base = format!(
                "{}/{INSTANCES_PATH}/{}/{slug}",
                self.inner.public_origin, metadata.registration.deployment
            );
            Some(PublicBase::parse(&base).map_err(invalid_metadata)?)
        };
        let app_origin = if surfaces.app_origin {
            let Some(origins) = &self.inner.app_origins else {
                return Err(RegistrationError::rejected(
                    RegistrationErrorCode::InvalidClientMetadata,
                    "this installation hosts no Apps, so no server has an app origin",
                ));
            };
            if !dns_label(slug.as_str()) {
                return Err(RegistrationError::rejected(
                    RegistrationErrorCode::InvalidClientMetadata,
                    format!("software_id `{slug}` is not a DNS label, so it names no app origin"),
                ));
            }
            Some(AppOrigin::parse(&origins.app_origin(slug)).map_err(invalid_metadata)?)
        } else {
            None
        };
        Ok((public_base, app_origin))
    }
}

fn verify(
    statement: &SoftwareStatement,
    metadata: &ClientMetadata,
    pinned: Option<&str>,
    audience: &url::Url,
    now: DateTime<Utc>,
) -> Result<(), RegistrationError> {
    if let Some(pinned) = pinned
        && pinned != metadata.key().thumbprint().as_str()
    {
        return Err(RegistrationError::rejected(
            RegistrationErrorCode::UnapprovedSoftwareStatement,
            "the namespace is pinned to another key",
        ));
    }
    verify_statement(statement, metadata, None, audience, now)
        .map_err(|error| RegistrationError::rejected(error.error_code(), error.to_string()))
}

fn decode<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, RegistrationError> {
    serde_json::from_slice(body).map_err(|error| {
        RegistrationError::rejected(
            RegistrationErrorCode::InvalidClientMetadata,
            format!(
                "the request body is not a valid registration document (line {}, column {})",
                error.line(),
                error.column()
            ),
        )
    })
}

/// RFC 1035 §2.3.1 as RFC 1123 §2.1 relaxes it: 1 to 63 lowercase letters, digits and
/// hyphens, neither first nor last a hyphen.
fn dns_label(value: &str) -> bool {
    (1..=63).contains(&value.len())
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn invalid_metadata(error: veoveo_hub_sdk::registration::DeclarationError) -> RegistrationError {
    RegistrationError::rejected(
        RegistrationErrorCode::InvalidClientMetadata,
        error.to_string(),
    )
}

fn new_client_id(slug: &veoveo_types::ServerSlug) -> anyhow::Result<OAuthClientId> {
    OAuthClientId::parse(format!("{slug}-{}", uuid::Uuid::now_v7().simple()))
        .context("derive the registration's client identifier")
}

/// Hexadecimal digits of the client identifier's random tail that name its login. With
/// the longest schema name they fill PostgreSQL's 63-byte identifier limit.
const LOGIN_SUFFIX_DIGITS: usize = 14;

/// The registration's login, `<schema>_<suffix>`, where the suffix ends the client
/// identifier.
fn registration_login(
    schema: &ServerSchema,
    client_id: &OAuthClientId,
) -> anyhow::Result<LoginName> {
    let client = client_id.as_str();
    let suffix = client
        .get(client.len().saturating_sub(LOGIN_SUFFIX_DIGITS)..)
        .context("the client identifier is shorter than a login suffix")?;
    schema
        .login(suffix)
        .context("derive the registration's login name")
}

/// 256 random bits, base64url without padding.
pub(crate) fn random_token() -> anyhow::Result<SecretString> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| anyhow::anyhow!("random source: {error}"))?;
    Ok(SecretString::from(URL_SAFE_NO_PAD.encode(bytes)))
}

pub(crate) fn digest(value: &str) -> Sha256Digest {
    Sha256Digest::from_bytes(Sha256::digest(value.as_bytes()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logins_end_with_the_client_identifier_and_fit_postgres_names() {
        let longest = veoveo_types::ServerSlug::parse("a".repeat(48)).unwrap();
        let schema = ServerSchema::new(&longest).unwrap();
        let client_id = new_client_id(&longest).unwrap();
        let login = registration_login(&schema, &client_id).unwrap();
        assert_eq!(login.as_str().len(), 63);
        assert!(client_id.as_str().ends_with(&login.as_str()[49..]));
        let short = veoveo_types::ServerSlug::parse("time-zones").unwrap();
        let client_id = new_client_id(&short).unwrap();
        let login = registration_login(&ServerSchema::new(&short).unwrap(), &client_id).unwrap();
        assert!(login.as_str().starts_with("time_zones_"));
        assert!(DatabaseIdentifier::new(login.as_str()).is_ok());
    }

    #[test]
    fn a_verification_key_is_published_after_the_signing_key_and_never_equals_it() {
        use veoveo_hub_sdk::registration::statement::ServerKeyPair;
        let signing_pair = ServerKeyPair::generate().unwrap();
        let signing_key = HubInternalSigningKey::new(signing_pair.pkcs8_der()).unwrap();
        let next = MlDsa87Jwk::new(ServerKeyPair::generate().unwrap().public_key().clone());
        let identity = |verification_key| RegistrationIdentity {
            issuer: TokenIssuer::parse("https://hub.example").unwrap(),
            signing_key: signing_key.clone(),
            verification_key,
        };
        let alone = serde_json::to_value(identity(None).access_token_keys().unwrap()).unwrap();
        assert_eq!(alone["keys"].as_array().unwrap().len(), 1);
        assert_eq!(alone["keys"][0]["kid"], signing_key.key_id());
        let both = serde_json::to_value(identity(Some(next.clone())).access_token_keys().unwrap())
            .unwrap();
        assert_eq!(
            both["keys"],
            serde_json::json!([signing_key.verification_key(), next])
        );
        assert!(both["keys"][1].get("priv").is_none());
        assert!(
            identity(Some(signing_key.verification_key()))
                .access_token_keys()
                .is_err()
        );
    }

    #[test]
    fn access_token_digests_name_their_algorithm() {
        let value = digest("registration-access-token");
        assert!(value.as_str().starts_with("sha256:"));
        assert_eq!(value, digest("registration-access-token"));
        assert_ne!(value, digest("another-token"));
    }
}
