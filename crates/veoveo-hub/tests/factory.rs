//! Factory sandboxes against a fake OpenShell gateway (`factory/gateway.rs`) and a fake
//! image builder, on a disposable database with the Hub's migrations. Each test applies
//! pushes as the Lore watcher will: the first push of a branch creates its instance in
//! its data environment, a registration provider with a new token and a sandbox of the
//! built image, the factory template's size and driver configuration, the base policy
//! with the repository's rules added, restart policy Always, the server's settings and
//! the fixed start command, which runs the mounted Lore, and an environment naming the
//! pushed revision, which the start syncs. A push of the same image, policy and template
//! stops the sandbox, gives it the start command and the new revision through the
//! gateway's sandbox update, keeping its disk, and starts it, whatever its phase once its
//! program has run, a crash loop included; a refused update is recorded and the next push
//! restarts the stopped sandbox; a sandbox that has not run its start command yet is
//! created again; a push of another image or another policy, or after
//! the template's size or driver configuration changed, deletes and creates it with a
//! new token, and a missing or unusable template is recorded and changes nothing else. No push updates a sandbox's configuration,
//! which the fake gateway refuses as it would the Hub's identity. A failed build and a
//! refused repository policy are recorded and change nothing else; a failed provider
//! creation leaves no dead end. Status reports OpenShell's phase, exit
//! code, restart count and conditions. Caps warn and, enforced, refuse. Removing an
//! instance whose server registered with the Hub binary removes its sandbox, provider,
//! instance, registration, login and database. The Hub binary's status route waits for
//! the applied revision to serve or fail, for callers with a grant on the repository
//! only. The inventory route answers what each caller may see, and a server carries its
//! whole factory for an administrator only when the installation registered that server,
//! never when it is an instance. An instance's own client receives its latest pusher's Lore token, and a
//! Computer's own client its owner's login token, or the token of the one repository its
//! scope names; neither client is taken for the other. A person who creates a repository
//! through the fake Lore owns it at once. No OpenShell, Lore, BuildKit or image is
//! involved: revisions, images and their digests are synthetic, and the fake builder's
//! digest is the SHA-256 of a `Dockerfile`'s text.
#[path = "factory/arrival.rs"]
mod arrival;
#[path = "support/catalog_admission.rs"]
mod catalog_admission;
#[path = "support/database.rs"]
mod database;
#[allow(
    dead_code,
    reason = "these tests use the factory's part of the fake gateway"
)]
#[path = "factory/gateway.rs"]
mod gateway;
#[path = "support/hub.rs"]
mod hub;
#[path = "factory/lore.rs"]
mod lore;
#[path = "support/servers.rs"]
mod servers;

use std::{
    collections::HashMap,
    future::Future,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::ExitStatus,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use database::TestDb;
use futures::future::BoxFuture;
use gateway::{Call, Gateway};
use openshell_sdk::{OpenShellClient, raw::proto as p};
use prost_types::{Struct, Value, value::Kind};
use secrecy::SecretString;
use serde_json::json;
use sha2::{Digest, Sha256};
use veoveo_hub::{
    HubCatalog, HubCatalogHandle, HubServerHealthState,
    computers::ComputerProvisionSpec,
    control_plane::FactoryConfiguration,
    data_environment::DatabaseName,
    execution::BranchName,
    factory::{
        self, Condition, Factory, Failure, InstanceClient, InstanceStatus, Phase, Prepared, Push,
        Revision, Stage,
        image::{Build, CacheNamespace, ImageBuildError, ImageName, PinnedImage},
        sandbox_name,
    },
    registration::NewInstance,
    store::{Computer, HubStore},
};
use veoveo_hub_sdk::{
    ForwardedRequest, HubInternalSigningKey, HubInternalTokenIssuer, HubInternalTokenVerifier,
    HubInternalTrustBundle, TokenAudience, TokenIssuer, registration::client::Registration,
};
use veoveo_hub_sdk_fixture::ledger::{self, LedgerDomain, LedgerTasks};
use veoveo_store::PlatformStore;
use veoveo_types::{DeploymentId, PrincipalId, Sha256Digest, TenantId};

/// How long one of these tests may take.
const BOUND: Duration = Duration::from_secs(180);
const WORKSPACE: &str = "factory";
/// The Lore repository every push here belongs to, a synthetic ID.
const REPOSITORY: &str = "0123456789abcdef0123456789abcdef";
const LORE: &str = "grpcs://lore.internal:41337";
/// The installation's base branch, whose instances use the installation database.
const BASE: &str = "dev";
/// The installation's factory template, and the Lore image its driver configuration
/// mounts, a synthetic reference.
const TEMPLATE_WORKSPACE: &str = "installation";
const TEMPLATE: &str = "factory-v1";
const LORE_IMAGE: &str = "registry.internal:5000/veoveo/lore@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// The settings variable the Hub binary reads the fake gateway's bearer from.
const GATEWAY_BEARER: &str = "VEOVEO_FACTORY_GATEWAY_TOKEN";
const BASE_POLICY: &str = r#"version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/usr, /etc]
  read_write: [/sandbox, /tmp]
network_policies:
  hub:
    endpoints:
      - {host: hub.example, port: 443}
    binaries:
      - path: /sandbox/src/**
  internet:
    endpoints:
      - {host: "**.*.*", ports: [80, 443]}
    binaries:
      - path: /**
"#;
const REPOSITORY_POLICY: &str = r#"version: 1
network_policies:
  packages:
    endpoints:
      - {host: packages.example, port: 443}
    binaries:
      - path: /**
"#;

/// An image builder that builds nothing: an image's digest is the SHA-256 of the text
/// of its context's `Dockerfile`, so unchanged content keeps its digest as with
/// BuildKit, and a `Dockerfile` that starts with `FAIL` fails with its text as
/// BuildKit's output. It records the names it was asked to build and the cache
/// namespaces it was given.
#[derive(Default)]
struct Builder {
    built: Mutex<Vec<String>>,
    caches: Mutex<Vec<CacheNamespace>>,
}

impl Build for Builder {
    fn build<'a>(
        &'a self,
        context: &'a Path,
        name: &'a ImageName,
        cache: &'a CacheNamespace,
    ) -> BoxFuture<'a, Result<PinnedImage, ImageBuildError>> {
        Box::pin(async move {
            let dockerfile = std::fs::read_to_string(context.join("Dockerfile"))?;
            self.built.lock().unwrap().push(name.as_str().to_owned());
            self.caches.lock().unwrap().push(cache.clone());
            if dockerfile.starts_with("FAIL") {
                return Err(ImageBuildError::Failed {
                    status: ExitStatus::from_raw(1 << 8),
                    output: dockerfile,
                });
            }
            Ok(built(name.as_str(), &dockerfile))
        })
    }
}

/// The image the fake builder returns for `dockerfile` under `name`.
fn built(name: &str, dockerfile: &str) -> PinnedImage {
    let digest = hex::encode(Sha256::digest(dockerfile.as_bytes()));
    PinnedImage::parse(format!(
        "registry.internal:5000/factory/{name}@sha256:{digest}"
    ))
    .unwrap()
}

struct Fixture {
    db: TestDb,
    gateway: Gateway,
    client: OpenShellClient,
    catalog: HubCatalogHandle,
    builder: Arc<Builder>,
    factory: Factory,
    directory: tempfile::TempDir,
}

impl Fixture {
    async fn start(caps: serde_json::Value) -> Self {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("factory-base.yaml"), BASE_POLICY).unwrap();
        let db = TestDb::new().await;
        let (gateway, client) = Gateway::start().await;
        gateway.set_template(
            TEMPLATE_WORKSPACE,
            factory_template("8", "16Gi", LORE_IMAGE),
        );
        let catalog = catalog();
        let builder = Arc::new(Builder::default());
        let factory = Factory::new(
            configuration(directory.path(), caps),
            catalog.clone(),
            client.clone(),
            db.a.clone(),
        )
        .unwrap()
        .with_builder(builder.clone());
        Self {
            db,
            gateway,
            client,
            catalog,
            builder,
            factory,
            directory,
        }
    }

    /// Another factory on the same gateway, database and builder, with other caps.
    fn with_caps(&self, caps: serde_json::Value) -> Factory {
        Factory::new(
            configuration(self.directory.path(), caps),
            self.catalog.clone(),
            self.client.clone(),
            self.db.a.clone(),
        )
        .unwrap()
        .with_builder(self.builder.clone())
    }

    /// Another factory on the same gateway, database and builder, whose live control plane
    /// grants `providers`; its configuration at start grants none. The test publishes
    /// other grants through the returned handle, as an installation does while the Hub
    /// runs.
    fn with_providers(&self, providers: serde_json::Value) -> (Factory, HubCatalogHandle) {
        let live = HubCatalogHandle::new(self.granting(providers));
        let factory = Factory::new(
            configuration(self.directory.path(), json!(null)),
            live.clone(),
            self.client.clone(),
            self.db.a.clone(),
        )
        .unwrap()
        .with_builder(self.builder.clone());
        (factory, live)
    }

    /// A control plane like `catalog()`'s, with the factory section, whose
    /// `factory.providers` are `providers`, and the native gateway it names.
    fn granting(&self, providers: serde_json::Value) -> Arc<HubCatalog> {
        let directory = tempfile::tempdir().unwrap();
        let installation =
            veoveo_hub::local::generate(directory.path(), "http://127.0.0.1:1").unwrap();
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&installation.config).unwrap()).unwrap();
        config["execution"]["baseBranch"] = json!(BASE);
        config["nativeUpstreams"] = json!({
            "gateway": "https://gateway.example/",
            "certificateAuthority": "/unused/ca.pem",
            "bearerEnvironment": GATEWAY_BEARER,
            "bindings": [],
        });
        let mut factory = configuration_json(
            self.directory.path(),
            "https://gateway.example/",
            Path::new("/unused/ca.pem"),
            json!(null),
        );
        factory["providers"] = providers;
        config["factory"] = factory;
        Arc::new(
            HubCatalog::from_control_plane(
                serde_json::from_value(config).unwrap(),
                catalog_admission::binding(),
            )
            .unwrap(),
        )
    }

    /// A revision's `openshell/` whose image `Dockerfile` is `dockerfile`.
    fn prepared(&self, dockerfile: &str, policy: Option<&str>) -> Prepared {
        let context = tempfile::tempdir_in(self.directory.path()).unwrap().keep();
        std::fs::write(context.join("Dockerfile"), dockerfile).unwrap();
        Prepared {
            image_context: context,
            policy: policy.map(str::to_owned),
            providers: None,
        }
    }

    async fn apply(&self, branch: &str, push: Push, prepared: Prepared) -> anyhow::Result<()> {
        self.factory
            .apply(REPOSITORY, &branch_name(branch), push, prepared)
            .await
    }

    async fn status(&self, branch: &str) -> Option<InstanceStatus> {
        self.factory
            .status(REPOSITORY, &branch_name(branch), Duration::ZERO)
            .await
            .unwrap()
    }

    fn sandbox(&self, deployment: DeploymentId) -> Option<p::Sandbox> {
        self.gateway.sandbox(WORKSPACE, &sandbox_name(deployment))
    }

    /// The registration token in the instance's registration provider.
    fn token(&self, deployment: DeploymentId) -> String {
        let name = format!("{}-registration", sandbox_name(deployment));
        self.gateway.credentials(WORKSPACE, &name).unwrap()["VEOVEO_REGISTRATION_SECRET"].clone()
    }

    /// The instance as its server would register: its deployment and the token its
    /// provider holds.
    fn instance(&self, deployment: DeploymentId) -> NewInstance {
        NewInstance {
            deployment,
            registration_token: SecretString::from(self.token(deployment)),
        }
    }
}

/// The installation's factory template: `cpu` and `memory`, and a driver configuration
/// that mounts `lore` read-only at `/opt/veoveo/lore`.
fn factory_template(cpu: &str, memory: &str, lore: &str) -> p::SandboxWorkloadTemplate {
    p::SandboxWorkloadTemplate {
        metadata: Some(p::ObjectMeta {
            name: TEMPLATE.into(),
            ..Default::default()
        }),
        spec: Some(p::SandboxWorkloadTemplateSpec {
            workload: Some(p::SandboxWorkloadConfig {
                resources: Some(p::SandboxResources {
                    cpu: cpu.into(),
                    memory: memory.into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            driver_config: Some(driver_config(lore)),
            ..Default::default()
        }),
    }
}

/// The driver configuration of a factory template that mounts `lore`.
fn driver_config(lore: &str) -> Struct {
    driver_config_with_limits(lore, None)
}

fn driver_config_with_limits(lore: &str, driver_memory: Option<&str>) -> Struct {
    fn value(json: serde_json::Value) -> Value {
        Value {
            kind: Some(match json {
                serde_json::Value::Object(map) => Kind::StructValue(Struct {
                    fields: map.into_iter().map(|(k, v)| (k, value(v))).collect(),
                }),
                serde_json::Value::Array(items) => Kind::ListValue(prost_types::ListValue {
                    values: items.into_iter().map(value).collect(),
                }),
                serde_json::Value::Bool(v) => Kind::BoolValue(v),
                serde_json::Value::String(v) => Kind::StringValue(v),
                other => panic!("no fixture value {other}"),
            }),
        }
    }
    let mut config = json!({"kubernetes": {
        "pod": {"runtime_class_name": "nvidia"},
        "volumes": [{"name": "lore", "image": {"reference": lore}}],
        "containers": {"agent": {
            "volume_mounts": [{"name": "lore", "mount_path": "/opt/veoveo/lore", "read_only": true}],
            "resources": {"requests": {"cpu": "0", "memory": "0"}}
        }}
    }});
    if let Some(memory) = driver_memory {
        config["kubernetes"]["containers"]["agent"]["resources"]["limits"] =
            json!({"cpu": "4", "memory": memory});
    }
    let Some(Kind::StructValue(config)) = value(config).kind else {
        unreachable!("the driver configuration is an object")
    };
    config
}

/// The installation's configuration, with the base branch set.
fn catalog() -> HubCatalogHandle {
    let directory = tempfile::tempdir().unwrap();
    let installation = veoveo_hub::local::generate(directory.path(), "http://127.0.0.1:1").unwrap();
    let mut config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&installation.config).unwrap()).unwrap();
    config["execution"]["baseBranch"] = json!(BASE);
    let plane = serde_json::from_value(config).unwrap();
    HubCatalogHandle::new(Arc::new(
        HubCatalog::from_control_plane(plane, catalog_admission::binding()).unwrap(),
    ))
}

fn configuration_json(
    directory: &Path,
    gateway: &str,
    authority: &Path,
    caps: serde_json::Value,
) -> serde_json::Value {
    json!({
        "gateway": {
            "endpoint": gateway,
            "certificateAuthority": authority,
            "bearerEnvironment": GATEWAY_BEARER,
        },
        "workspace": WORKSPACE,
        "policyFile": directory.join("factory-base.yaml"),
        "template": {"workspace": TEMPLATE_WORKSPACE, "name": TEMPLATE},
        "port": 8800,
        "hubIssuer": "https://hub.example",
        "loreServer": LORE,
        "registrationProfile": "vv-factory-registration",
        "loreProfile": "vv-factory-lore",
        "imageBuilder": {
            "buildkit": "tcp://buildkitd.internal:1234",
            "registry": "registry.internal:5000",
        },
        "caps": caps,
    })
}

fn configuration(directory: &Path, caps: serde_json::Value) -> FactoryConfiguration {
    serde_json::from_value(configuration_json(
        directory,
        "https://gateway.example/",
        Path::new("/unused/ca.pem"),
        caps,
    ))
    .unwrap()
}

/// A synthetic revision, the digit repeated, pushed by `pusher`.
fn push(revision: char, pusher: &str) -> Push {
    Push {
        revision: revision_of(revision),
        pusher: PrincipalId::parse(pusher).unwrap(),
    }
}

fn revision_of(digit: char) -> Revision {
    Revision::parse(digit.to_string().repeat(64)).unwrap()
}

/// The revision the sandbox's environment names, which its start syncs.
fn revision_in(sandbox: &p::Sandbox) -> String {
    sandbox.spec.as_ref().unwrap().environment["VEOVEO_REVISION"].clone()
}

fn branch_name(branch: &str) -> BranchName {
    BranchName::parse(branch).unwrap()
}

fn scope() -> Option<p::WorkspaceSelector> {
    Some(p::WorkspaceSelector {
        selection: Some(p::workspace_selector::Selection::Workspace(
            WORKSPACE.into(),
        )),
    })
}

/// The digest the Hub keeps of a registration token.
fn digest(token: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(token.as_bytes())))
}

async fn bounded(test: impl Future<Output = ()>) {
    tokio::time::timeout(BOUND, test)
        .await
        .expect("the factory test exceeded its bound");
}

#[tokio::test]
async fn a_first_push_creates_the_instance_in_its_data_environment() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        fixture
            .apply(
                "dev/jose/x",
                push('1', "alice"),
                fixture.prepared("FROM a", Some(REPOSITORY_POLICY)),
            )
            .await
            .unwrap();
        let status = fixture.status("dev/jose/x").await.unwrap();
        let deployment = status.deployment;
        let name = sandbox_name(deployment);
        assert_eq!(
            *fixture.builder.built.lock().unwrap(),
            std::slice::from_ref(&name)
        );
        // The build's cache mounts are the branch's own.
        assert_eq!(
            *fixture.builder.caches.lock().unwrap(),
            [CacheNamespace::of(REPOSITORY, &branch_name("dev/jose/x"))]
        );

        let calls = fixture.gateway.take_calls();
        let [
            Call::DeleteProvider(previous),
            Call::CreateProvider(provider),
            Call::DeleteProvider(previous_lore),
            Call::CreateProvider(lore),
            Call::ConfigureProviderRefresh(refresh),
            Call::RotateProviderCredential(rotate),
            Call::CreateSandbox(sandbox),
        ] = calls.as_slice()
        else {
            panic!("unexpected requests: {calls:?}");
        };
        // The Lore provider starts without a credential: the gateway refreshes it with
        // the instance's own client, whose identifier is the deployment, and mints its
        // first token before the sandbox starts.
        let lore_provider = format!("{name}-lore");
        assert_eq!(
            (previous_lore.name.as_str(), previous_lore.allow_missing),
            (lore_provider.as_str(), true)
        );
        assert_eq!(lore.workspace_scope, scope());
        let lore = lore.provider.as_ref().unwrap();
        assert_eq!(lore.metadata.as_ref().unwrap().name, lore_provider);
        assert_eq!(lore.r#type, "vv-factory-lore");
        assert!(lore.credentials.is_empty());
        assert_eq!(
            (
                refresh.workspace_scope.clone(),
                refresh.provider.as_str(),
                refresh.credential_key.as_str(),
                refresh.strategy,
                refresh.secret_material_keys.as_slice(),
            ),
            (
                scope(),
                lore_provider.as_str(),
                "LORE_ACCESS_TOKEN",
                p::ProviderCredentialRefreshStrategy::Oauth2ClientCredentials as i32,
                ["client_secret".to_owned()].as_slice(),
            )
        );
        assert_eq!(refresh.material["client_id"], deployment.to_string());
        let secret = &refresh.material["client_secret"];
        assert_eq!(
            factory::instance_client(&fixture.db.a, &deployment.to_string(), secret)
                .await
                .unwrap(),
            Some(InstanceClient {
                deployment,
                pusher: Some(PrincipalId::parse("alice").unwrap()),
                repository: REPOSITORY.into(),
                linked: None,
            })
        );
        for (client, secret) in [
            (DeploymentId::new().to_string(), secret.as_str()),
            (deployment.to_string(), "another-secret"),
        ] {
            assert_eq!(
                factory::instance_client(&fixture.db.a, &client, secret)
                    .await
                    .unwrap(),
                None
            );
        }
        assert_eq!(
            (rotate.provider.as_str(), rotate.credential_key.as_str()),
            (lore_provider.as_str(), "LORE_ACCESS_TOKEN")
        );
        let registration = format!("{name}-registration");
        assert_eq!(
            (previous.name.as_str(), previous.allow_missing),
            (registration.as_str(), true)
        );
        assert_eq!(provider.workspace_scope, scope());
        let provider = provider.provider.as_ref().unwrap();
        assert_eq!(provider.metadata.as_ref().unwrap().name, registration);
        assert_eq!(provider.r#type, "vv-factory-registration");
        let token = fixture.token(deployment);
        assert_eq!(
            provider.credentials,
            HashMap::from([("VEOVEO_REGISTRATION_SECRET".to_owned(), token.clone())])
        );
        assert_eq!(
            token_digest(&fixture.db.a, deployment).await,
            digest(&token)
        );

        assert_eq!(sandbox.workspace_scope, scope());
        assert_eq!(sandbox.name, name);
        let spec = sandbox.spec.as_ref().unwrap();
        let template = spec.template.as_ref().unwrap();
        assert_eq!(template.image, built(&name, "FROM a").as_str());
        assert_eq!(template.resources, Some(limits("8", "16Gi")));
        assert_eq!(template.driver_config, Some(driver_config(LORE_IMAGE)));
        assert_eq!(spec.restart_policy, p::SandboxRestartPolicy::Always as i32);
        assert_eq!(spec.providers, [registration, lore_provider]);
        assert_eq!(
            spec.environment,
            HashMap::from([
                ("VEOVEO_DEPLOYMENT_ID".to_owned(), deployment.to_string()),
                ("LORE_IDENTITY".to_owned(), deployment.to_string()),
                (
                    "VEOVEO_PUBLIC_BASE_URL".to_owned(),
                    format!("http://{name}.internal:8800")
                ),
                ("VEOVEO_PORT".to_owned(), "8800".to_owned()),
                (
                    "VEOVEO_HUB_ISSUER".to_owned(),
                    "https://hub.example".to_owned()
                ),
                ("VEOVEO_REVISION".to_owned(), revision_of('1').to_string()),
            ])
        );
        assert_eq!(
            spec.command,
            [
                "/bin/sh",
                "-c",
                "set -e\n\
                 [ -d /sandbox/src/.lore ] || timeout -k 10 120 /opt/veoveo/lore/usr/local/bin/lore clone \"$1\" /sandbox/src --branch \"$2\"\n\
                 cd /sandbox/src\n\
                 timeout -k 10 120 /opt/veoveo/lore/usr/local/bin/lore sync --reset \"$2@$VEOVEO_REVISION\"\n\
                 exec ./openshell/run",
                "factory",
                &format!("{LORE}/{REPOSITORY}"),
                "dev/jose/x",
            ]
        );
        let policy = spec.policy.as_ref().unwrap();
        let base = openshell_policy::parse_sandbox_policy(BASE_POLICY).unwrap();
        assert_eq!(policy.filesystem, base.filesystem);
        let mut rules = policy.network_policies.keys().collect::<Vec<_>>();
        rules.sort();
        assert_eq!(rules, ["hub", "internet", "packages"]);

        assert_eq!(status.workspace, WORKSPACE);
        assert_eq!(status.sandbox_name, name);
        assert_eq!(status.sandbox_id, Some(format!("{name}-id")));
        assert_eq!(status.applied_revision, Some(revision_of('1')));
        assert_eq!(status.serving_revision, None);
        assert_eq!(status.failed, None);
        assert_eq!(status.warning, None);
        assert_eq!(status.sandbox.unwrap().phase, Phase::Provisioning);

        // The branch's data environment has a database of its own, and the base
        // branch's instances use the installation database.
        let environment = DatabaseName::of_branch(&branch_name("dev/jose/x"));
        assert_eq!(
            instance_database(&fixture.db.a, deployment).await,
            environment
        );
        assert!(database_exists(&fixture.db.a, &environment).await);
        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let base = fixture.status(BASE).await.unwrap();
        assert_eq!(
            instance_database(&fixture.db.a, base.deployment).await,
            DatabaseName::installation(&fixture.db.a).unwrap()
        );
        assert!(fixture.status("dev/jose/y").await.is_none());
        assert!(
            fixture
                .factory
                .apply(
                    "not-a-repository",
                    &branch_name(BASE),
                    push('2', "alice"),
                    fixture.prepared("FROM a", None)
                )
                .await
                .is_err()
        );
    })
    .await;
}

#[tokio::test]
async fn a_push_restarts_an_unchanged_image_and_recreates_a_changed_one() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        let prepared = |dockerfile| fixture.prepared(dockerfile, Some(REPOSITORY_POLICY));
        fixture
            .apply(BASE, push('1', "alice"), prepared("FROM a"))
            .await
            .unwrap();
        let deployment = fixture.status(BASE).await.unwrap().deployment;
        let name = sandbox_name(deployment);
        fixture.gateway.take_calls();

        // A sandbox still provisioning has not run its start command, and its environment
        // names the revision it was created with: it is created again with the new one,
        // since its disk holds no build to keep.
        fixture
            .apply(BASE, push('2', "bob"), prepared("FROM a"))
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        assert!(
            matches!(calls.first(), Some(Call::DeleteSandbox(_)))
                && matches!(calls.last(), Some(Call::CreateSandbox(_))),
            "unexpected requests: {calls:?}"
        );
        assert_eq!(
            revision_in(&fixture.sandbox(deployment).unwrap()),
            revision_of('2').to_string()
        );
        assert_eq!(
            fixture.status(BASE).await.unwrap().applied_revision,
            Some(revision_of('2'))
        );

        fixture
            .gateway
            .set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
        served(&fixture.db.a, deployment).await;
        let serving = fixture.status(BASE).await.unwrap();
        assert_eq!(serving.serving_revision, Some(revision_of('2')));
        assert!(serving.settled());
        fixture
            .apply(BASE, push('3', "bob"), prepared("FROM a"))
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        let [
            Call::RotateProviderCredential(_),
            Call::StopSandbox(stop),
            Call::UpdateSandbox(update),
            Call::StartSandbox(start),
        ] = calls.as_slice()
        else {
            panic!("unexpected requests: {calls:?}");
        };
        assert_eq!(
            (stop.workspace_scope.clone(), stop.name.as_str()),
            (scope(), name.as_str())
        );
        // The stopped sandbox keeps its disk and gets the start command and the pushed
        // revision, at the version OpenShell reported once it stopped.
        let stopped_version = update.expected_resource_version;
        assert!(stopped_version > 0);
        assert_eq!(update.name, name);
        let restarted_sandbox = fixture.sandbox(deployment).unwrap();
        assert_eq!(
            update.command.as_ref().unwrap().argv,
            restarted_sandbox.spec.as_ref().unwrap().command
        );
        assert_eq!(
            revision_in(&restarted_sandbox),
            revision_of('3').to_string()
        );
        assert_eq!(start.name, name);
        let restarted = fixture.status(BASE).await.unwrap();
        assert_eq!(restarted.applied_revision, Some(revision_of('3')));
        assert_eq!(restarted.failed, None);
        assert_eq!(restarted.sandbox.unwrap().phase, Phase::Starting);
        // The restart ended what the server served, until it registers or resumes.
        assert_eq!(restarted.serving_revision, None);
        let first_token = fixture.token(deployment);

        fixture
            .apply(BASE, push('4', "bob"), prepared("FROM b"))
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        let [
            Call::DeleteSandbox(delete),
            Call::DeleteProvider(previous),
            Call::CreateProvider(_),
            Call::DeleteProvider(previous_lore),
            Call::CreateProvider(_),
            Call::ConfigureProviderRefresh(_),
            Call::RotateProviderCredential(_),
            Call::CreateSandbox(create),
        ] = calls.as_slice()
        else {
            panic!("unexpected requests: {calls:?}");
        };
        assert_eq!(previous_lore.name, format!("{name}-lore"));
        assert_eq!(
            (delete.name.as_str(), delete.allow_missing),
            (name.as_str(), true)
        );
        assert_eq!(previous.name, format!("{name}-registration"));
        assert_eq!(create.name, name);
        let created = fixture.sandbox(deployment).unwrap();
        assert_eq!(
            created.spec.unwrap().template.unwrap().image,
            built(&name, "FROM b").as_str()
        );
        // The new sandbox's disk is empty, and its server registers with a new token.
        let token = fixture.token(deployment);
        assert_ne!(token, first_token);
        assert_eq!(
            token_digest(&fixture.db.a, deployment).await,
            digest(&token)
        );
        assert_eq!(
            fixture.gateway.providers(WORKSPACE),
            [format!("{name}-lore"), format!("{name}-registration")]
        );
        let recreated = fixture.status(BASE).await.unwrap();
        assert_eq!(recreated.applied_revision, Some(revision_of('4')));
        assert_eq!(recreated.sandbox.unwrap().phase, Phase::Provisioning);
    })
    .await;
}

#[tokio::test]
async fn a_push_recreates_a_sandbox_whose_policy_changed() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let deployment = fixture.status(BASE).await.unwrap().deployment;
        let name = sandbox_name(deployment);
        let rules = || {
            let sandbox = fixture.sandbox(deployment).unwrap();
            let mut rules = sandbox
                .spec
                .unwrap()
                .policy
                .unwrap()
                .network_policies
                .into_keys()
                .collect::<Vec<_>>();
            rules.sort();
            rules
        };
        assert_eq!(rules(), ["hub", "internet"]);
        let ready = async || {
            fixture
                .gateway
                .set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
            served(&fixture.db.a, deployment).await;
            fixture.gateway.take_calls();
        };
        ready().await;
        let first_token = fixture.token(deployment);

        // The same image with the repository's rules added: OpenShell's identity for the
        // Hub cannot update the sandbox's policy, so the Hub replaces the sandbox, whose
        // disk starts empty and whose server registers with a new token.
        fixture
            .apply(
                BASE,
                push('2', "bob"),
                fixture.prepared("FROM a", Some(REPOSITORY_POLICY)),
            )
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        let [
            Call::DeleteSandbox(delete),
            Call::DeleteProvider(_),
            Call::CreateProvider(_),
            Call::DeleteProvider(_),
            Call::CreateProvider(_),
            Call::ConfigureProviderRefresh(_),
            Call::RotateProviderCredential(_),
            Call::CreateSandbox(create),
        ] = calls.as_slice()
        else {
            panic!("unexpected requests: {calls:?}");
        };
        assert_eq!((delete.name.as_str(), create.name.as_str()), (name.as_str(), name.as_str()));
        assert_eq!(
            create.spec.as_ref().unwrap().template.as_ref().unwrap().image,
            built(&name, "FROM a").as_str()
        );
        assert_eq!(rules(), ["hub", "internet", "packages"]);
        assert_ne!(fixture.token(deployment), first_token);
        let recreated = fixture.status(BASE).await.unwrap();
        assert_eq!(recreated.applied_revision, Some(revision_of('2')));
        assert_eq!(recreated.serving_revision, None);
        assert_eq!(recreated.failed, None);
        assert_eq!(recreated.sandbox.unwrap().phase, Phase::Provisioning);

        // The same repository policy again compares equal to the one OpenShell recorded
        // in its canonical form: the sandbox restarts.
        ready().await;
        fixture
            .apply(
                BASE,
                push('3', "bob"),
                fixture.prepared("FROM a", Some(REPOSITORY_POLICY)),
            )
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        let [
            Call::RotateProviderCredential(_),
            Call::StopSandbox(_),
            Call::UpdateSandbox(_),
            Call::StartSandbox(_),
        ] = calls.as_slice()
        else {
            panic!("unexpected requests: {calls:?}");
        };

        // Removing the repository's rules replaces the sandbox again.
        ready().await;
        fixture
            .apply(BASE, push('4', "bob"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        let [Call::DeleteSandbox(_), .., Call::CreateSandbox(_)] = calls.as_slice() else {
            panic!("unexpected requests: {calls:?}");
        };
        assert_eq!(rules(), ["hub", "internet"]);

        // A repository policy the Hub refuses is recorded and changes nothing else.
        ready().await;
        let token = fixture.token(deployment);
        let error = fixture
            .apply(
                BASE,
                push('5', "bob"),
                fixture.prepared(
                    "FROM a",
                    Some("version: 1\nnetwork_policies:\n  internet:\n    endpoints:\n      - {host: packages.example, port: 443}\n    binaries:\n      - path: /**\n"),
                ),
            )
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("redefines"), "{error:#}");
        assert_eq!(fixture.gateway.take_calls(), []);
        let status = fixture.status(BASE).await.unwrap();
        let Some(Failure { stage, message }) = &status.failed else {
            panic!("the refused policy is recorded");
        };
        assert_eq!(*stage, Stage::Create);
        assert!(
            message.contains("the installation's network policy `internet`"),
            "{message}"
        );
        assert_eq!(status.applied_revision, Some(revision_of('4')));
        assert_eq!(status.serving_revision, Some(revision_of('4')));
        assert_eq!(fixture.token(deployment), token);
        assert_eq!(rules(), ["hub", "internet"]);
    })
    .await;
}

#[tokio::test]
async fn a_push_recreates_a_sandbox_whose_factory_template_changed() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        let prepared = || fixture.prepared("FROM a", None);
        fixture
            .apply(BASE, push('1', "alice"), prepared())
            .await
            .unwrap();
        let deployment = fixture.status(BASE).await.unwrap().deployment;
        let name = sandbox_name(deployment);
        let ready = async || {
            fixture
                .gateway
                .set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
            served(&fixture.db.a, deployment).await;
            fixture.gateway.take_calls();
        };
        let template = || {
            fixture
                .sandbox(deployment)
                .unwrap()
                .spec
                .unwrap()
                .template
                .unwrap()
        };
        let restarted = |calls: &[Call]| {
            matches!(
                calls,
                [
                    Call::RotateProviderCredential(_),
                    Call::StopSandbox(_),
                    Call::UpdateSandbox(_),
                    Call::StartSandbox(_),
                ]
            )
        };
        let recreated =
            |calls: &[Call]| matches!(calls, [Call::DeleteSandbox(_), .., Call::CreateSandbox(_)]);

        // The template published again as a new object with the same size and driver
        // configuration changes nothing the sandbox runs: it restarts.
        ready().await;
        fixture.gateway.set_template(
            TEMPLATE_WORKSPACE,
            factory_template("8", "16Gi", LORE_IMAGE),
        );
        fixture
            .apply(BASE, push('2', "alice"), prepared())
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        assert!(restarted(&calls), "unexpected requests: {calls:?}");

        // Another size recreates the sandbox with it at the next push.
        ready().await;
        fixture.gateway.set_template(
            TEMPLATE_WORKSPACE,
            factory_template("8", "32Gi", LORE_IMAGE),
        );
        fixture
            .apply(BASE, push('3', "alice"), prepared())
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        assert!(recreated(&calls), "unexpected requests: {calls:?}");
        assert_eq!(template().resources, Some(limits("8", "32Gi")));

        // So does another driver configuration, such as a new Lore image.
        ready().await;
        let upgraded = format!(
            "registry.internal:5000/veoveo/lore@sha256:{}",
            "b".repeat(64)
        );
        fixture
            .gateway
            .set_template(TEMPLATE_WORKSPACE, factory_template("8", "32Gi", &upgraded));
        fixture
            .apply(BASE, push('4', "alice"), prepared())
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        assert!(recreated(&calls), "unexpected requests: {calls:?}");
        let created = template();
        assert_eq!(created.driver_config, Some(driver_config(&upgraded)));
        assert_eq!(created.image, built(&name, "FROM a").as_str());

        // A missing template, or one that names an image, fails the push at its creation
        // and leaves the serving sandbox as it was.
        ready().await;
        fixture
            .gateway
            .remove_template(TEMPLATE_WORKSPACE, TEMPLATE);
        let mut imaged = factory_template("8", "32Gi", &upgraded);
        imaged
            .spec
            .as_mut()
            .unwrap()
            .workload
            .as_mut()
            .unwrap()
            .image = "registry.internal:5000/veoveo/factory@sha256:0".into();
        for (revision, published, cause) in [
            (
                '5',
                None,
                "the factory template `factory-v1` in workspace `installation` does not exist",
            ),
            (
                '6',
                Some(imaged),
                "the factory template `factory-v1` in workspace `installation` is not usable",
            ),
        ] {
            if let Some(published) = published {
                fixture.gateway.set_template(TEMPLATE_WORKSPACE, published);
            }
            let error = fixture
                .apply(BASE, push(revision, "alice"), prepared())
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains(cause), "{error:#}");
            assert_eq!(fixture.gateway.take_calls(), []);
            let status = fixture.status(BASE).await.unwrap();
            let Some(Failure { stage, message }) = &status.failed else {
                panic!("the unusable template is recorded");
            };
            assert_eq!(*stage, Stage::Create);
            assert!(message.contains(cause), "{message}");
            assert_eq!(status.applied_revision, Some(revision_of('4')));
            assert_eq!(status.serving_revision, Some(revision_of('4')));
            assert_eq!(template().driver_config, Some(driver_config(&upgraded)));
        }
    })
    .await;
}

#[tokio::test]
async fn a_push_restarts_a_crash_looping_sandbox() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let deployment = fixture.status(BASE).await.unwrap().deployment;
        let name = sandbox_name(deployment);
        // A failed program waiting out its backoff, and one OpenShell is restarting.
        for (revision, phase, restarts) in [
            ('2', p::SandboxPhase::Error, 3),
            ('3', p::SandboxPhase::Starting, 2),
        ] {
            fixture.gateway.set_status(
                WORKSPACE,
                &name,
                p::SandboxStatus {
                    phase: phase as i32,
                    exit_code: Some(101),
                    restart_count: restarts,
                    ..Default::default()
                },
            );
            assert!(fixture.status(BASE).await.unwrap().settled());
            fixture.gateway.take_calls();
            fixture
                .apply(
                    BASE,
                    push(revision, "alice"),
                    fixture.prepared("FROM a", None),
                )
                .await
                .unwrap();
            let calls = fixture.gateway.take_calls();
            let [
                Call::RotateProviderCredential(_),
                Call::StopSandbox(_),
                Call::UpdateSandbox(_),
                Call::StartSandbox(_),
            ] = calls.as_slice()
            else {
                panic!("unexpected requests in {phase:?}: {calls:?}");
            };
            assert_eq!(
                revision_in(&fixture.sandbox(deployment).unwrap()),
                revision_of(revision).to_string()
            );
            let status = fixture.status(BASE).await.unwrap();
            let sandbox = status.sandbox.clone().unwrap();
            assert_eq!((sandbox.phase, sandbox.restart_count), (Phase::Starting, 0));
            assert_eq!(status.applied_revision, Some(revision_of(revision)));
            assert_eq!(status.failed, None);
            assert!(
                !status.settled(),
                "the restarted program has not failed yet"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn status_updates_retry_the_versioned_write_only_and_stop_after_two_retries() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let deployment = fixture.status(BASE).await.unwrap().deployment;
        let name = sandbox_name(deployment);
        fixture
            .gateway
            .set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
        fixture.gateway.take_calls();
        fixture.gateway.observe_before_updates(2);
        fixture
            .apply(BASE, push('2', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        assert!(matches!(
            fixture.gateway.take_calls().as_slice(),
            [
                Call::RotateProviderCredential(_),
                Call::StopSandbox(_),
                Call::UpdateSandbox(_),
                Call::StartSandbox(_)
            ]
        ));
        assert_eq!(
            revision_in(&fixture.sandbox(deployment).unwrap()),
            revision_of('2').to_string()
        );
        fixture
            .gateway
            .set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
        fixture.gateway.observe_before_updates(3);
        fixture
            .apply(BASE, push('3', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap_err();
        let status = fixture.status(BASE).await.unwrap();
        assert_eq!(status.sandbox.unwrap().phase, Phase::Stopped);
        assert_eq!(status.applied_revision, Some(revision_of('2')));
        assert!(
            status
                .failed
                .unwrap()
                .message
                .contains("resource version mismatch")
        );
    })
    .await;
}

#[tokio::test]
async fn a_refused_update_is_recorded_and_the_next_push_restarts_the_stopped_sandbox() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let deployment = fixture.status(BASE).await.unwrap().deployment;
        let name = sandbox_name(deployment);
        fixture
            .gateway
            .set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
        // A gateway without sandbox updates enabled refuses the update.
        fixture.gateway.refuse_next(
            "UpdateSandbox",
            tonic::Status::failed_precondition("sandbox updates are not enabled"),
        );
        fixture
            .apply(BASE, push('2', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap_err();
        let status = fixture.status(BASE).await.unwrap();
        let Some(Failure { stage, message }) = &status.failed else {
            panic!("the refused update is recorded");
        };
        assert_eq!(*stage, Stage::Restart);
        assert!(
            message.contains("sandbox updates are not enabled"),
            "{message}"
        );
        assert_eq!(status.applied_revision, Some(revision_of('1')));
        let sandbox = fixture.sandbox(deployment).unwrap();
        assert_eq!(revision_in(&sandbox), revision_of('1').to_string());
        assert_eq!(status.sandbox.unwrap().phase, Phase::Stopped);

        fixture.gateway.take_calls();
        fixture
            .apply(BASE, push('2', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        let [
            Call::RotateProviderCredential(_),
            Call::StopSandbox(_),
            Call::UpdateSandbox(_),
            Call::StartSandbox(_),
        ] = calls.as_slice()
        else {
            panic!("unexpected requests: {calls:?}");
        };
        let status = fixture.status(BASE).await.unwrap();
        assert_eq!(status.failed, None);
        assert_eq!(status.applied_revision, Some(revision_of('2')));
        assert_eq!(
            revision_in(&fixture.sandbox(deployment).unwrap()),
            revision_of('2').to_string()
        );
    })
    .await;
}

#[tokio::test]
async fn ambiguous_sandbox_evidence_cannot_retire_or_confirm_a_registration() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let deployment = fixture.status(BASE).await.unwrap().deployment;
        let name = sandbox_name(deployment);
        let gateway = &fixture.gateway;
        gateway.set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
        served(&fixture.db.a, deployment).await;
        let factory = &fixture.factory;
        let registration = factory.inventory().await.unwrap()[0].served_at.unwrap();
        let current = fixture.sandbox(deployment).unwrap();
        let metadata = current.metadata.clone().unwrap();
        let mut other = current.clone();
        let identity = other.metadata.as_mut().unwrap();
        identity.id = "other-id".into();
        identity.name = "other".into();

        // An unreadable last page cannot prove the instance missing.
        gateway.sandbox_page("", vec![other.clone()], "more");
        gateway.sandbox_page("more", vec![p::Sandbox::default()], "");
        let result = factory.reconcile_serving().await;
        assert_eq!(
            factory.inventory().await.unwrap()[0].served_at,
            Some(registration)
        );
        assert!(result.is_err());

        let mut stopped = current.clone();
        stopped.status.as_mut().unwrap().phase = p::SandboxPhase::Stopped as i32;
        gateway.sandbox_page("", vec![current.clone()], "more");
        gateway.sandbox_page("more", vec![stopped], "");
        assert!(factory.reconcile_serving().await.is_err());
        gateway.sandbox_page("", vec![other.clone()], "more");
        gateway.sandbox_page("more", vec![current.clone()], "more");
        assert!(factory.inventory().await.is_err());

        for invalid in [
            p::ObjectMeta {
                workspace: "elsewhere".into(),
                ..metadata.clone()
            },
            p::ObjectMeta {
                id: String::new(),
                ..metadata.clone()
            },
            p::ObjectMeta {
                name: String::new(),
                ..metadata.clone()
            },
        ] {
            gateway.set_metadata(WORKSPACE, &name, invalid);
            assert!(factory.inventory().await.is_err());
            assert!(
                factory
                    .status(REPOSITORY, &branch_name(BASE), Duration::ZERO)
                    .await
                    .is_err()
            );
        }
        gateway.set_metadata(WORKSPACE, &name, other.metadata.clone().unwrap());
        assert!(
            factory
                .status(REPOSITORY, &branch_name(BASE), Duration::ZERO)
                .await
                .is_err()
        );
        gateway.set_metadata(WORKSPACE, &name, metadata);
        gateway.sandbox_page("", vec![other], "more");
        gateway.sandbox_page("more", vec![current], "");
        let recovered = factory.inventory().await.unwrap();
        assert_eq!(recovered[0].served_at, Some(registration));
        assert_eq!(recovered[0].status.serving_revision, Some(revision_of('1')));

        gateway.remove_sandbox(WORKSPACE, &name);
        factory.reconcile_serving().await.unwrap();
        assert!(factory.inventory().await.unwrap()[0].served_at.is_none());
    })
    .await;
}

#[tokio::test]
async fn native_restart_requires_a_new_registration_even_with_the_same_sandbox() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let deployment = fixture.status(BASE).await.unwrap().deployment;
        let name = sandbox_name(deployment);
        let ready = p::SandboxPhase::Ready;
        fixture.gateway.set_phase(WORKSPACE, &name, ready);
        served(&fixture.db.a, deployment).await;
        let before = fixture.status(BASE).await.unwrap();
        assert_eq!(before.serving_revision, Some(revision_of('1')));
        let registration = fixture.factory.inventory().await.unwrap()[0]
            .served_at
            .unwrap();

        fixture.gateway.refuse_next(
            "ListSandboxes",
            tonic::Status::unavailable("gateway restarting"),
        );
        assert!(fixture.factory.reconcile_serving().await.is_err());
        assert_eq!(
            fixture.status(BASE).await.unwrap().serving_revision,
            before.serving_revision
        );

        // A missing process time cannot confirm serving or prove termination.
        fixture.gateway.set_status(
            WORKSPACE,
            &name,
            p::SandboxStatus {
                phase: ready as i32,
                ..Default::default()
            },
        );
        fixture.factory.reconcile_serving().await.unwrap();
        let unknown = fixture.factory.inventory().await.unwrap();
        assert_eq!(unknown[0].served_at, Some(registration));
        assert_eq!(unknown[0].status.serving_revision, None);

        fixture.gateway.set_status(
            WORKSPACE,
            &name,
            p::SandboxStatus {
                phase: ready as i32,
                main_process_started_time: Some(prost_types::Timestamp {
                    seconds: registration.timestamp() + 1,
                    nanos: 0,
                }),
                ..Default::default()
            },
        );
        let restarted = fixture.status(BASE).await.unwrap();
        assert_eq!(restarted.sandbox_id, before.sandbox_id);
        assert_eq!(restarted.applied_revision, before.applied_revision);
        assert_eq!(restarted.serving_revision, None);
        assert!(!restarted.settled());
        fixture.factory.reconcile_serving().await.unwrap();
        assert!(
            fixture.factory.inventory().await.unwrap()[0]
                .served_at
                .is_none()
        );
        fixture.gateway.set_phase(WORKSPACE, &name, ready);
        served(&fixture.db.a, deployment).await;
        fixture.factory.reconcile_serving().await.unwrap();
        assert_eq!(
            fixture.status(BASE).await.unwrap().serving_revision,
            Some(revision_of('1'))
        );
        fixture
            .gateway
            .set_phase(WORKSPACE, &name, p::SandboxPhase::Stopped);
        fixture.factory.reconcile_serving().await.unwrap();
        assert!(
            fixture.factory.inventory().await.unwrap()[0]
                .served_at
                .is_none()
        );
    })
    .await;
}

#[tokio::test]
async fn a_failed_build_leaves_the_serving_instance_untouched() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let deployment = fixture.status(BASE).await.unwrap().deployment;
        let name = sandbox_name(deployment);
        fixture
            .gateway
            .set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
        served(&fixture.db.a, deployment).await;
        let token = fixture.token(deployment);
        fixture.gateway.take_calls();

        let error = fixture
            .apply(
                BASE,
                push('2', "bob"),
                fixture.prepared("FAIL: unknown instruction", None),
            )
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("FAIL: unknown instruction"),
            "{error:#}"
        );
        assert_eq!(fixture.gateway.take_calls(), []);
        let status = fixture.status(BASE).await.unwrap();
        let Some(Failure { stage, message }) = &status.failed else {
            panic!("the failed build is recorded");
        };
        assert_eq!(*stage, Stage::Build);
        assert!(message.contains("BuildKit failed the build"), "{message}");
        assert!(message.contains("FAIL: unknown instruction"), "{message}");
        assert_eq!(status.applied_revision, Some(revision_of('1')));
        assert_eq!(status.serving_revision, Some(revision_of('1')));
        assert_eq!(status.sandbox.as_ref().unwrap().phase, Phase::Ready);
        assert!(status.settled());
        assert_eq!(fixture.token(deployment), token);
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["failed"]["stage"], "build");

        // The next push that builds is applied and clears the failure.
        fixture
            .apply(BASE, push('3', "bob"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let status = fixture.status(BASE).await.unwrap();
        assert_eq!(status.failed, None);
        assert_eq!(status.applied_revision, Some(revision_of('3')));

        // A first push that fails to build leaves an instance without a sandbox that
        // shows why.
        fixture
            .apply(
                "dev/broken",
                push('1', "bob"),
                fixture.prepared("FAIL: no base image", None),
            )
            .await
            .unwrap_err();
        let broken = fixture.status("dev/broken").await.unwrap();
        assert_eq!(broken.failed.unwrap().stage, Stage::Build);
        assert_eq!((broken.sandbox, broken.applied_revision), (None, None));
        assert!(fixture.sandbox(broken.deployment).is_none());
    })
    .await;
}

#[tokio::test]
async fn a_failed_provider_creation_gets_a_new_token_on_the_next_push() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        fixture.gateway.refuse_next(
            "CreateProvider",
            tonic::Status::unavailable("the gateway is restarting"),
        );
        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap_err();
        let status = fixture.status(BASE).await.unwrap();
        let deployment = status.deployment;
        let Some(Failure { stage, message }) = status.failed else {
            panic!("the failed creation is recorded");
        };
        assert_eq!(stage, Stage::Create);
        assert!(message.contains("the gateway is restarting"), "{message}");
        assert!(fixture.sandbox(deployment).is_none());
        let lost = token_digest(&fixture.db.a, deployment).await;
        fixture.gateway.take_calls();

        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        let [
            Call::DeleteProvider(_),
            Call::CreateProvider(_),
            Call::DeleteProvider(_),
            Call::CreateProvider(_),
            Call::ConfigureProviderRefresh(_),
            Call::RotateProviderCredential(_),
            Call::CreateSandbox(_),
        ] = calls.as_slice()
        else {
            panic!("unexpected requests: {calls:?}");
        };
        let token = fixture.token(deployment);
        let current = token_digest(&fixture.db.a, deployment).await;
        assert_eq!(current, digest(&token));
        assert_ne!(current, lost, "the token no provider received is replaced");
        let status = fixture.status(BASE).await.unwrap();
        assert_eq!(status.failed, None);
        assert_eq!(status.applied_revision, Some(revision_of('1')));
    })
    .await;
}

#[tokio::test]
async fn status_reports_the_sandbox_as_openshell_does() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let deployment = fixture.status(BASE).await.unwrap().deployment;
        let name = sandbox_name(deployment);
        let unschedulable = "0/1 nodes are available: 1 Insufficient cpu.";
        fixture.gateway.set_status(
            WORKSPACE,
            &name,
            p::SandboxStatus {
                phase: p::SandboxPhase::Provisioning as i32,
                exit_code: Some(101),
                restart_count: 2,
                conditions: vec![p::SandboxCondition {
                    r#type: "PodScheduled".into(),
                    status: "False".into(),
                    reason: "Unschedulable".into(),
                    message: unschedulable.into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        let status = fixture.status(BASE).await.unwrap();
        let sandbox = status.sandbox.clone().unwrap();
        assert_eq!(sandbox.phase, Phase::Provisioning);
        assert_eq!(sandbox.exit_code, Some(101));
        assert_eq!(sandbox.restart_count, 2);
        assert_eq!(
            sandbox.conditions,
            [Condition {
                kind: "PodScheduled".into(),
                status: "False".into(),
                reason: "Unschedulable".into(),
                message: unschedulable.into(),
            }]
        );
        assert_eq!(
            sandbox.unmet().as_deref(),
            Some("PodScheduled: Unschedulable: 0/1 nodes are available: 1 Insufficient cpu.")
        );
        assert_eq!(status.health().state, HubServerHealthState::Degraded);
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(json["deployment"], deployment.to_string());
        assert_eq!(json["workspace"], WORKSPACE);
        assert_eq!(json["sandboxName"], name);
        assert_eq!(json["sandbox"]["phase"], "provisioning");
        assert_eq!(json["sandbox"]["exitCode"], 101);
        assert_eq!(json["sandbox"]["restartCount"], 2);
        assert_eq!(json["sandbox"]["conditions"][0]["type"], "PodScheduled");
        assert_eq!(json["appliedRevision"], "1".repeat(64));
        assert_eq!(json["servingRevision"], serde_json::Value::Null);

        for (phase, health) in [
            (p::SandboxPhase::Ready, HubServerHealthState::Degraded),
            (p::SandboxPhase::Error, HubServerHealthState::Offline),
        ] {
            fixture.gateway.set_phase(WORKSPACE, &name, phase);
            let status = fixture.status(BASE).await.unwrap();
            assert_eq!(status.health().state, health);
        }

        // OpenShell removes a sandbox that never becomes ready: the instance's status
        // says so, and the next push creates the sandbox again.
        fixture.gateway.remove_sandbox(WORKSPACE, &name);
        let status = fixture.status(BASE).await.unwrap();
        assert!(status.sandbox.is_none());
        let failed = status
            .failed
            .clone()
            .expect("a removed sandbox is a failure");
        assert_eq!(failed.stage, Stage::Create);
        assert!(
            failed.message.contains("next push creates it again"),
            "{}",
            failed.message
        );
        assert!(status.settled());
        assert_eq!(status.health().state, HubServerHealthState::Offline);
        fixture
            .apply(BASE, push('2', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let status = fixture.status(BASE).await.unwrap();
        assert!(status.sandbox.is_some());
        assert_eq!(status.failed, None);
    })
    .await;
}

#[tokio::test]
async fn caps_warn_above_the_cap_and_refuse_when_enforced() {
    bounded(async {
        let fixture = Fixture::start(json!({"instancesPerUser": 1})).await;
        for (branch, pusher) in [
            ("dev/alice/a", "alice"),
            ("dev/alice/b", "alice"),
            ("dev/bob/a", "bob"),
        ] {
            fixture
                .apply(branch, push('1', pusher), fixture.prepared("FROM a", None))
                .await
                .unwrap();
        }
        let fixture = &fixture;
        let warning = |branch| async move { fixture.status(branch).await.unwrap().warning };
        assert_eq!(warning("dev/alice/a").await, None);
        assert_eq!(
            warning("dev/alice/b").await.as_deref(),
            Some("alice is the latest pusher of 2 instances, above the cap of 1")
        );
        assert_eq!(warning("dev/bob/a").await, None);

        let enforced = fixture.with_caps(json!({"instancesPerUser": 1, "enforce": true}));
        let error = enforced
            .apply(
                REPOSITORY,
                &branch_name("dev/alice/c"),
                push('1', "alice"),
                fixture.prepared("FROM a", None),
            )
            .await
            .unwrap_err();
        let message = "alice is the latest pusher of 3 instances, above the cap of 1";
        assert_eq!(error.to_string(), message);
        let status = fixture.status("dev/alice/c").await.unwrap();
        assert_eq!(
            status.failed,
            Some(Failure {
                stage: Stage::Capacity,
                message: message.into()
            })
        );
        assert_eq!((status.sandbox, status.applied_revision), (None, None));
        assert!(fixture.sandbox(status.deployment).is_none());
    })
    .await;
}

#[tokio::test]
async fn removing_an_instance_deletes_its_sandbox_providers_registrations_and_database() {
    bounded(async {
        let _ = veoveo_hub_sdk::tls::install();
        let fixture = Fixture::start(json!(null)).await;
        let installation = tempfile::tempdir().unwrap();
        let hub = hub::Hub::start(installation.path(), &fixture.db, Duration::from_secs(60)).await;
        let http = reqwest::Client::new();
        let store = &fixture.db.a;
        fixture
            .apply(
                "feature",
                push('1', "alice"),
                fixture.prepared("FROM a", None),
            )
            .await
            .unwrap();
        let deployment = fixture.status("feature").await.unwrap().deployment;
        let name = sandbox_name(deployment);
        let environment = instance_database(store, deployment).await;
        assert_eq!(
            environment,
            DatabaseName::of_branch(&branch_name("feature"))
        );
        // The fixture server stands in for the sandbox's server and registers with the
        // token of the instance's provider.
        let served = servers::serve_instance(
            &hub,
            &http,
            "ledger",
            ledger::authorization().unwrap(),
            &fixture.instance(deployment),
            async |registration, _, _| {
                servers::hosted::<LedgerDomain>(registration, &http)
                    .handler(|| ledger::hosted(LedgerTasks::default()))
                    .build()
            },
        )
        .await;
        fixture
            .gateway
            .set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
        assert_eq!(
            fixture.status("feature").await.unwrap().serving_revision,
            Some(revision_of('1')),
            "the registration serves the applied revision"
        );
        let registered = logins(store, deployment).await;
        assert_eq!(registered.len(), 1);
        assert!(role_exists(store, &registered[0]).await);
        fixture.gateway.take_calls();

        fixture
            .factory
            .remove(REPOSITORY, &branch_name("feature"))
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        let [
            Call::DeleteSandbox(sandbox),
            Call::DeleteProvider(provider),
            Call::DeleteProvider(lore),
        ] = calls.as_slice()
        else {
            panic!("unexpected requests: {calls:?}");
        };
        assert_eq!(
            (sandbox.workspace_scope.clone(), sandbox.name.as_str()),
            (scope(), name.as_str())
        );
        assert_eq!(provider.name, format!("{name}-registration"));
        assert_eq!(lore.name, format!("{name}-lore"));
        assert!(fixture.sandbox(deployment).is_none());
        assert!(fixture.gateway.providers(WORKSPACE).is_empty());
        assert!(logins(store, deployment).await.is_empty());
        assert!(!role_exists(store, &registered[0]).await);
        assert!(fixture.status("feature").await.is_none());
        assert!(!database_exists(store, &environment).await);
        // Removing what is gone changes nothing.
        fixture
            .factory
            .remove(REPOSITORY, &branch_name("feature"))
            .await
            .unwrap();
        assert_eq!(fixture.gateway.take_calls(), []);
        drop(served);
    })
    .await;
}

/// The Hub binary with the factory on the fake gateway, over TLS, and a Lore grant on
/// the repository for its `member` caller only.
async fn factory_hub(fixture: &Fixture, directory: &Path) -> hub::Hub {
    factory_hub_with(fixture, directory, |_| {}).await
}

async fn factory_hub_with(
    fixture: &Fixture,
    directory: &Path,
    configure: impl FnOnce(&mut serde_json::Value),
) -> hub::Hub {
    let (gateway, authority) = fixture.gateway.serve_tls().await;
    let authority_file = directory.join("gateway-ca.pem");
    std::fs::write(&authority_file, authority).unwrap();
    let factory = configuration_json(
        fixture.directory.path(),
        gateway.as_str(),
        &authority_file,
        json!(null),
    );
    let installation = directory.join("installation");
    std::fs::create_dir(&installation).unwrap();
    hub::Hub::start_with(
        &installation,
        &fixture.db,
        Duration::from_secs(60),
        &[(GATEWAY_BEARER, "synthetic-gateway-bearer".to_owned())],
        |config| {
            let issuer = config["authorizationServers"][0]["issuer"]
                .as_str()
                .unwrap()
                .to_owned();
            config["execution"]["baseBranch"] = json!(BASE);
            config["nativeUpstreams"] = json!({
                "gateway": gateway.as_str(),
                "certificateAuthority": authority_file,
                "bearerEnvironment": GATEWAY_BEARER,
                "bindings": [],
            });
            config["factory"] = factory;
            config["lore"] = json!({
                "deployments": [{
                    "id": "source", "resourceName": "native-source",
                    "audience": "https://lore.internal/native", "endpoint": LORE,
                    "authorizationServer": "local", "policyVersion": "local",
                    "loginScopes": ["native:login", "offline_access"],
                    "scopeTemplate": "source-{id}", "resourceIdTemplate": "{id}",
                    "tokenLifetimeSeconds": 120,
                }],
                "repositories": [
                    {"deployment": "source", "id": REPOSITORY, "tenant": "local", "title": "Served"},
                ],
                "assignments": [{
                    "deployment": "source", "repository": REPOSITORY, "tenant": "local",
                    "principal": format!("{issuer}#acceptance-member"), "actions": [],
                }],
            });
            configure(config);
        },
    )
    .await
}

#[tokio::test]
async fn the_status_route_waits_for_the_applied_revision_to_serve_or_fail() {
    bounded(async {
        let _ = veoveo_hub_sdk::tls::install();
        let fixture = Fixture::start(json!(null)).await;
        let directory = tempfile::tempdir().unwrap();
        let hub = factory_hub(&fixture, directory.path()).await;
        let http = reqwest::Client::new();
        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let deployment = fixture.status(BASE).await.unwrap().deployment;
        let name = sandbox_name(deployment);

        let member = hub.access_token(&http, hub.caller("member")).await;
        let admin = hub.access_token(&http, hub.caller("admin")).await;
        let (code, body) = get_status(&http, &hub.base, &admin, BASE, 0).await;
        assert_eq!(code, reqwest::StatusCode::FORBIDDEN, "{body}");
        assert_eq!(
            body["type"],
            "https://veoveo.ai/problems/instance-forbidden"
        );
        let (code, body) = get_status(&http, &hub.base, &member, "dev/none", 0).await;
        assert_eq!(code, reqwest::StatusCode::NOT_FOUND, "{body}");
        assert!(
            body["detail"]
                .as_str()
                .unwrap()
                .ends_with("; nobody watches the repository"),
            "{body}"
        );
        let (code, body) = get_status(&http, &hub.base, &member, BASE, 0).await;
        assert_eq!(code, reqwest::StatusCode::OK, "{body}");
        assert_eq!(body["deployment"], deployment.to_string());
        assert_eq!(body["sandboxName"], name);
        assert_eq!(body["workspace"], WORKSPACE);
        assert_eq!(body["sandbox"]["phase"], "provisioning");
        assert_eq!(body["appliedRevision"], "1".repeat(64));
        assert_eq!(body["servingRevision"], serde_json::Value::Null);
        // Nobody watches the repository and no push failed to be prepared.
        assert_eq!(body["watch"], serde_json::Value::Null);
        assert_eq!(body["prepareFailure"], serde_json::Value::Null);

        // The wait ends once the sandbox is ready and its server registered.
        let started = Instant::now();
        let waiting = tokio::spawn({
            let (base, http, member) = (hub.base.clone(), http.clone(), member.clone());
            async move { get_status(&http, &base, &member, BASE, 30).await }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!waiting.is_finished(), "nothing serves yet");
        fixture
            .gateway
            .set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
        let served = servers::serve_instance(
            &hub,
            &http,
            "ledger",
            ledger::authorization().unwrap(),
            &fixture.instance(deployment),
            async |registration, _, _| {
                servers::hosted::<LedgerDomain>(registration, &http)
                    .handler(|| ledger::hosted(LedgerTasks::default()))
                    .build()
            },
        )
        .await;
        let (code, body) = waiting.await.unwrap();
        assert_eq!(code, reqwest::StatusCode::OK, "{body}");
        assert_eq!(body["servingRevision"], "1".repeat(64));
        assert_eq!(body["sandbox"]["phase"], "ready");
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{:?}",
            started.elapsed()
        );

        // A push restarts the sandbox, and the wait ends when its program exits, as a
        // broken push's would.
        fixture
            .apply(BASE, push('2', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let started = Instant::now();
        let waiting = tokio::spawn({
            let (base, http, member) = (hub.base.clone(), http.clone(), member.clone());
            async move { get_status(&http, &base, &member, BASE, 30).await }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !waiting.is_finished(),
            "the restarted program has not exited"
        );
        fixture.gateway.set_status(
            WORKSPACE,
            &name,
            p::SandboxStatus {
                phase: p::SandboxPhase::Starting as i32,
                exit_code: Some(101),
                restart_count: 1,
                ..Default::default()
            },
        );
        let (code, body) = waiting.await.unwrap();
        assert_eq!(code, reqwest::StatusCode::OK, "{body}");
        assert_eq!(body["appliedRevision"], "2".repeat(64));
        assert_eq!(body["servingRevision"], serde_json::Value::Null);
        assert_eq!(body["sandbox"]["exitCode"], 101);
        assert_eq!(body["sandbox"]["restartCount"], 1);
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{:?}",
            started.elapsed()
        );

        // The fix is pushed; the restarted server resumes its saved registration, as the
        // SDK does on start, and the wait ends.
        fixture
            .apply(BASE, push('3', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let waiting = tokio::spawn({
            let (base, http, member) = (hub.base.clone(), http.clone(), member.clone());
            async move { get_status(&http, &base, &member, BASE, 30).await }
        });
        fixture
            .gateway
            .set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!waiting.is_finished(), "the server has not resumed");
        served.client.read(&served.registration).await.unwrap();
        let (code, body) = waiting.await.unwrap();
        assert_eq!(code, reqwest::StatusCode::OK, "{body}");
        assert_eq!(body["servingRevision"], "3".repeat(64));
        assert_eq!(body["failed"], serde_json::Value::Null);
        drop(served);
    })
    .await;
}

#[tokio::test]
async fn the_inventory_answers_what_each_caller_may_see() {
    bounded(async {
        let _ = veoveo_hub_sdk::tls::install();
        let fixture = Fixture::start(json!(null)).await;
        let directory = tempfile::tempdir().unwrap();
        let hub = factory_hub(&fixture, directory.path()).await;
        let http = reqwest::Client::new();
        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let member = hub.access_token(&http, hub.caller("member")).await;
        let admin = hub.access_token(&http, hub.caller("admin")).await;

        // A person sees what their grants reach, and their own route.
        let (code, body) = get_inventory(&http, &hub.base, &member, "own").await;
        assert_eq!(code, reqwest::StatusCode::OK, "{body}");
        assert_eq!(body["scope"], "own");
        assert_eq!(body["baseBranch"], BASE);
        assert!(body.get("selections").is_none(), "{body}");
        let repository = &body["repositories"][0];
        assert_eq!(repository["title"], "Served");
        assert_eq!(repository["reached"], true);
        let instance = &repository["instances"][0];
        assert_eq!(instance["branch"], BASE);
        assert_eq!(
            instance["detail"]["status"]["appliedRevision"],
            "1".repeat(64)
        );
        // Lore issues the instance's token as its latest pusher, who holds no grant here.
        assert_eq!(instance["detail"]["pusher"], "alice");
        assert_eq!(instance["detail"]["pusherHoldsGrant"], false);
        assert_eq!(body["databases"][0]["name"], instance["detail"]["database"]);

        // An administrator's own scope reaches only their own grants, and the whole
        // factory answers their administrative read.
        let (code, body) = get_inventory(&http, &hub.base, &admin, "own").await;
        assert_eq!(code, reqwest::StatusCode::OK, "{body}");
        assert_eq!(body["repositories"], json!([]));
        let (code, body) = get_inventory(&http, &hub.base, &admin, "tenant").await;
        assert_eq!(code, reqwest::StatusCode::OK, "{body}");
        assert_eq!(body["scope"], "tenant");
        assert_eq!(body["selections"], json!([]));
        assert_eq!(body["repositories"][0]["instances"][0]["branch"], BASE);

        // A person who is no administrator does not read the whole factory.
        let (code, body) = get_inventory(&http, &hub.base, &member, "tenant").await;
        assert_eq!(code, reqwest::StatusCode::FORBIDDEN, "{body}");
    })
    .await;
}

#[tokio::test]
async fn the_whole_factory_follows_administration_in_whichever_profile_the_policy_admits_it() {
    bounded(async {
        let _ = veoveo_hub_sdk::tls::install();
        let fixture = Fixture::start(json!(null)).await;
        let directory = tempfile::tempdir().unwrap();
        let hub = factory_hub_with(&fixture, directory.path(), |config| {
            let mut second = config["profiles"][0].clone();
            second["id"] = json!("second");
            second["protectedResource"] = json!(
                second["protectedResource"]
                    .as_str()
                    .unwrap()
                    .replace("/mcp/local", "/mcp/second")
            );
            config["profiles"].as_array_mut().unwrap().push(second);
            for rule in config["policies"][0]["rules"].as_array_mut().unwrap() {
                if rule["id"] == "fixture-control-plane" {
                    rule["profiles"] = json!(["second"]);
                }
            }
        })
        .await;
        let http = reqwest::Client::new();
        let admin = hub.access_token(&http, hub.caller("admin")).await;
        // The caller comes through `local`, where the policy admits no administration.
        let administrative = http
            .get(format!("{}/admin/local/control-plane", hub.base))
            .bearer_auth(&admin)
            .send()
            .await
            .unwrap();
        assert_eq!(administrative.status(), reqwest::StatusCode::FORBIDDEN);
        let (code, body) = get_inventory(&http, &hub.base, &admin, "tenant").await;
        assert_eq!(code, reqwest::StatusCode::OK, "{body}");
        let member = hub.access_token(&http, hub.caller("member")).await;
        let (code, body) = get_inventory(&http, &hub.base, &member, "tenant").await;
        assert_eq!(code, reqwest::StatusCode::FORBIDDEN, "{body}");
    })
    .await;
}

#[tokio::test]
async fn a_server_the_installation_registered_carries_the_whole_factory_and_an_instance_does_not() {
    bounded(async {
        let _ = veoveo_hub_sdk::tls::install();
        let fixture = Fixture::start(json!(null)).await;
        let directory = tempfile::tempdir().unwrap();
        let hub = factory_hub(&fixture, directory.path()).await;
        let http = reqwest::Client::new();
        let mut declaration = ledger::authorization().unwrap();
        declaration.calls_hub = true;
        let hosted = async |registration: &Registration| {
            servers::hosted::<LedgerDomain>(registration, &http)
                .handler(|| ledger::hosted(LedgerTasks::default()))
                .build()
        };
        let installed = servers::serve(
            &hub,
            &http,
            "ledger",
            declaration.clone(),
            async |registration, _, _| hosted(registration).await,
        )
        .await;

        // An instance acts with the code someone pushed: its caller's own scope, and no more.
        fixture
            .apply(BASE, push('1', "alice"), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let deployment = fixture.status(BASE).await.unwrap().deployment;
        let instance = servers::serve_instance(
            &hub,
            &http,
            "ledger",
            declaration,
            &fixture.instance(deployment),
            async |registration, _, _| hosted(registration).await,
        )
        .await;
        let endpoint = instance.metadata.registration.endpoint.url();
        fixture.gateway.forward_to(
            format!(
                "{}:{}",
                endpoint.host_str().unwrap(),
                endpoint.port().unwrap()
            )
            .parse()
            .unwrap(),
        );
        fixture
            .gateway
            .set_phase(WORKSPACE, &sandbox_name(deployment), p::SandboxPhase::Ready);
        let admin = forwarded_through_the_hub(&hub, &http, &instance, "admin").await;
        let token = exchanged_for_the_hub(&hub, &http, &instance, &admin).await;
        let (code, body) = get_inventory(&http, &hub.base, &token, "tenant").await;
        assert_eq!(code, reqwest::StatusCode::FORBIDDEN, "{body}");
        let (code, body) = get_inventory(&http, &hub.base, &token, "own").await;
        assert_eq!(code, reqwest::StatusCode::OK, "{body}");

        // A server the installation registered carries it for an administrator, and reaches
        // no administrative route.
        let forwarded = forwarded_to(&hub, &instance, &installed, &admin);
        let token = exchanged_for_the_hub(&hub, &http, &installed, &forwarded).await;
        let (code, body) = get_inventory(&http, &hub.base, &token, "tenant").await;
        assert_eq!(code, reqwest::StatusCode::OK, "{body}");
        assert_eq!(body["scope"], "tenant");
        let administrative = http
            .get(format!("{}/admin/local/control-plane", hub.base))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(administrative.status(), reqwest::StatusCode::FORBIDDEN);

        // For a caller who is no administrator, it carries nothing more than their own scope.
        let member = forwarded_through_the_hub(&hub, &http, &instance, "member").await;
        let forwarded = forwarded_to(&hub, &instance, &installed, &member);
        let token = exchanged_for_the_hub(&hub, &http, &installed, &forwarded).await;
        let (code, body) = get_inventory(&http, &hub.base, &token, "tenant").await;
        assert_eq!(code, reqwest::StatusCode::FORBIDDEN, "{body}");
    })
    .await;
}

/// The token the Hub forwards to `server` when `role` reaches it through the Hub.
async fn forwarded_through_the_hub(
    hub: &hub::Hub,
    http: &reqwest::Client,
    server: &servers::Served,
    role: &str,
) -> String {
    let token = hub.access_token(http, hub.caller(role)).await;
    let client = servers::mcp_client(hub, token).await;
    client.list_all_tools().await.unwrap();
    client.cancel().await.unwrap();
    server.bearers.last()
}

/// What the Hub would forward to `to` for the caller of `forwarded`, a token it forwarded to
/// `from`: the same caller, signed with the Hub's key, addressed to the other server.
fn forwarded_to(
    hub: &hub::Hub,
    from: &servers::Served,
    to: &servers::Served,
    forwarded: &str,
) -> String {
    use base64::Engine as _;
    let key = HubInternalSigningKey::new(
        base64::engine::general_purpose::STANDARD
            .decode(hub.secret("VEOVEO_FORWARDED_TOKEN_KEY_B64"))
            .unwrap(),
    )
    .unwrap();
    let trust = HubInternalTrustBundle::from_key_set(
        &veoveo_hub_sdk::registration::MlDsa87JwkSet::new(vec![key.verification_key()]).unwrap(),
    )
    .unwrap();
    let issuer = TokenIssuer::parse(&hub.base).unwrap();
    let identity = HubInternalTokenVerifier::new(
        issuer.clone(),
        TokenAudience {
            deployment: from.metadata.registration.deployment,
            server: from.metadata.slug().clone(),
            resource: veoveo_hub_sdk::registration::ResourceIndicator::from(
                &from.metadata.registration.endpoint,
            ),
        },
        trust,
    )
    .verify(forwarded)
    .unwrap();
    HubInternalTokenIssuer::new(issuer, key)
        .unwrap()
        .issue(ForwardedRequest {
            deployment: to.metadata.registration.deployment,
            profile: identity.profile,
            server: to.metadata.slug().clone(),
            audience: veoveo_hub_sdk::registration::ResourceIndicator::from(
                &to.metadata.registration.endpoint,
            ),
            client: identity.client,
            actor: identity.actor,
            authority: identity.authority,
            permissions: identity.permissions,
            request_context: identity.request_context,
            acting_server: None,
            acting_task: None,
            delegation_context: None,
            expires_at: chrono::Utc::now() + chrono::TimeDelta::minutes(5),
        })
        .unwrap()
        .bearer_token
}

/// The token `server` presents to the Hub for the caller of `forwarded`, exchanged for the
/// caller's profile and naming no permissions.
async fn exchanged_for_the_hub(
    hub: &hub::Hub,
    http: &reqwest::Client,
    server: &servers::Served,
    forwarded: &str,
) -> String {
    let (status, exchanged) = servers::exchange(
        hub,
        http,
        server,
        (forwarded, veoveo_hub_sdk::calls::ACCESS_TOKEN_TOKEN_TYPE),
        Some(json!([{"type": "https://veoveo.ai/oauth/permissions", "actions": []}])),
        Some(&format!("{}/mcp/local", hub.base)),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{exchanged}");
    exchanged["access_token"].as_str().unwrap().to_owned()
}

/// `GET /factory/local/instances` with `token` for `scope`.
async fn get_inventory(
    http: &reqwest::Client,
    base: &str,
    token: &str,
    scope: &str,
) -> (reqwest::StatusCode, serde_json::Value) {
    let response = http
        .get(format!("{base}/factory/local/instances?scope={scope}"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

/// `GET /factory/local/instance` with `token` for `branch` of the repository.
async fn get_status(
    http: &reqwest::Client,
    base: &str,
    token: &str,
    branch: &str,
    wait: u64,
) -> (reqwest::StatusCode, serde_json::Value) {
    let mut url = url::Url::parse(&format!("{base}/factory/local/instance")).unwrap();
    url.query_pairs_mut()
        .append_pair("repository", REPOSITORY)
        .append_pair("branch", branch)
        .append_pair("wait", &wait.to_string());
    let response = http.get(url).bearer_auth(token).send().await.unwrap();
    let status = response.status();
    (status, response.json().await.unwrap())
}

/// Kubernetes resource limits, as OpenShell's command line sends them.
fn limits(cpu: &str, memory: &str) -> Struct {
    let text = |value: &str| Value {
        kind: Some(Kind::StringValue(value.into())),
    };
    Struct {
        fields: [(
            "limits".to_owned(),
            Value {
                kind: Some(Kind::StructValue(Struct {
                    fields: [
                        ("cpu".to_owned(), text(cpu)),
                        ("memory".to_owned(), text(memory)),
                    ]
                    .into(),
                })),
            },
        )]
        .into(),
    }
}

async fn logins(store: &PlatformStore, deployment: DeploymentId) -> Vec<String> {
    sqlx::query_file_scalar!("tests/factory/logins.sql", deployment.as_uuid())
        .fetch_all(store.pool())
        .await
        .unwrap()
}

async fn role_exists(store: &PlatformStore, role: &str) -> bool {
    sqlx::query_file_scalar!("tests/factory/role_exists.sql", role)
        .fetch_one(store.pool())
        .await
        .unwrap()
}

async fn database_exists(store: &PlatformStore, database: &DatabaseName) -> bool {
    sqlx::query_file_scalar!("tests/factory/database_exists.sql", database.as_str())
        .fetch_one(store.pool())
        .await
        .unwrap()
}

async fn instance_database(store: &PlatformStore, deployment: DeploymentId) -> DatabaseName {
    let database =
        sqlx::query_file_scalar!("tests/factory/instance_database.sql", deployment.as_uuid())
            .fetch_one(store.pool())
            .await
            .unwrap();
    DatabaseName::parse(database).unwrap()
}

async fn token_digest(store: &PlatformStore, deployment: DeploymentId) -> String {
    sqlx::query_file_scalar!("tests/factory/token_digest.sql", deployment.as_uuid())
        .fetch_one(store.pool())
        .await
        .unwrap()
}

/// What the Hub records when the instance's server registers or resumes.
async fn served(store: &PlatformStore, deployment: DeploymentId) {
    sqlx::query_file!("tests/factory/served.sql", deployment.as_uuid())
        .execute(store.pool())
        .await
        .unwrap();
}

/// A Lore deployment whose repository Alice and Bob may use, and its public client.
fn native_section(config: &mut serde_json::Value) {
    config["lore"] = json!({
        "deployments": [{
            "id": "source", "resourceName": "native-source", "audience": NATIVE_RESOURCE,
            "endpoint": LORE, "authorizationServer": "local",
            "policyVersion": "local", "loginScopes": ["native:login", "offline_access"],
            "scopeTemplate": "source-{id}", "resourceIdTemplate": "{id}",
            "tokenLifetimeSeconds": 120
        }],
        "repositories": [
            {"deployment": "source", "id": REPOSITORY, "tenant": "local", "title": "Served"}
        ],
        "assignments": [
            {"deployment": "source", "repository": REPOSITORY, "tenant": "local", "principal": ALICE, "actions": []},
            {"deployment": "source", "repository": REPOSITORY, "tenant": "local", "principal": BOB, "actions": []}
        ]
    });
    config["oauthClients"].as_array_mut().unwrap().push(json!({
        "id": "native-cli", "authorizationServer": "local",
        "invocationMode": "direct", "allowedResources": [NATIVE_RESOURCE],
        "grantTypes": ["device_authorization", "refresh_token", "token_exchange"],
        "authMethods": ["none"], "allowedScopes": ["native:login", "offline_access"]
    }));
}

const NATIVE_RESOURCE: &str = "https://native.example/source";
const ALICE: &str = "https://identity.example#alice";
const BOB: &str = "https://identity.example#bob";

/// The claims of a token, as the Lore server reads them after verifying it.
fn claims(token: &str) -> serde_json::Value {
    use base64::Engine as _;
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap()
}

/// A token request of an instance's client, as the gateway's refresh sends it.
async fn refresh(
    http: &reqwest::Client,
    hub: &hub::Hub,
    pairs: &[(&str, &str)],
) -> (reqwest::StatusCode, serde_json::Value) {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().copied())
        .finish();
    let response = http
        .post(format!("{}/oauth/token", hub.base))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .unwrap();
    (response.status(), response.json().await.unwrap())
}

#[tokio::test]
async fn an_instances_lore_token_acts_as_its_latest_pusher_under_their_grant() {
    bounded(async {
        let _ = veoveo_hub_sdk::tls::install();
        let fixture = Fixture::start(json!(null)).await;
        let installation = tempfile::tempdir().unwrap();
        let hub = hub::Hub::start_with(
            installation.path(),
            &fixture.db,
            Duration::from_secs(60),
            &[],
            native_section,
        )
        .await;
        fixture
            .gateway
            .set_token_url(format!("{}/oauth/token", hub.base));
        // Each sandbox is ready at once, so every later push restarts it.
        fixture.gateway.ready_on_start();
        let branch = "dev/alice/x";
        let lore = |deployment| format!("{}-lore", sandbox_name(deployment));
        let token = |deployment| {
            fixture
                .gateway
                .credentials(WORKSPACE, &lore(deployment))
                .unwrap()["LORE_ACCESS_TOKEN"]
                .clone()
        };

        // The first push mints the instance's first token, for its pusher, before its
        // sandbox starts.
        fixture
            .apply(branch, push('1', ALICE), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let deployment = fixture.status(branch).await.unwrap().deployment;
        let first = claims(&token(deployment));
        assert_eq!(first["identity"], ALICE);
        assert_eq!(first["aud"], NATIVE_RESOURCE);
        assert_eq!(
            first["resources"],
            json!([{"resource_id": REPOSITORY, "permission": []}])
        );
        assert_eq!(first["root_domains"], json!(["lore.internal"]));

        // Each push refreshes the token for its pusher.
        fixture
            .apply(branch, push('2', BOB), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        assert_eq!(claims(&token(deployment))["identity"], BOB);

        // A pusher who lost the grant gets no token; the push is recorded as failed.
        let mut plane = hub.control_plane().await;
        plane["lore"]["assignments"]
            .as_array_mut()
            .unwrap()
            .retain(|assignment| assignment["principal"] != BOB);
        hub.publish_control_plane(&plane).await;
        let material = fixture
            .gateway
            .refresh_material(WORKSPACE, &lore(deployment), "LORE_ACCESS_TOKEN")
            .unwrap();
        let http = reqwest::Client::new();
        let client = [
            ("grant_type", "client_credentials"),
            ("client_id", material["client_id"].as_str()),
            ("client_secret", material["client_secret"].as_str()),
        ];
        assert_eq!(material["client_id"], deployment.to_string());
        let (status, refused) = refresh(&http, &hub, &client).await;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(refused["error"], "invalid_grant");
        assert!(
            fixture
                .apply(branch, push('3', BOB), fixture.prepared("FROM a", None))
                .await
                .is_err()
        );
        let Some(Failure { stage, message }) = fixture.status(branch).await.unwrap().failed else {
            panic!("the refused refresh is recorded");
        };
        assert_eq!(stage, Stage::Restart);
        assert!(
            message.contains("refresh the instance's Lore token")
                && message.contains("invalid_grant"),
            "{message}"
        );

        // A push by someone who holds the grant serves again.
        fixture
            .apply(branch, push('4', ALICE), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        assert_eq!(claims(&token(deployment))["identity"], ALICE);

        // The client authenticates with its own secret and requests nothing else.
        let wrong = [
            ("grant_type", "client_credentials"),
            ("client_id", material["client_id"].as_str()),
            ("client_secret", "another-secret"),
        ];
        assert_eq!(
            refresh(&http, &hub, &wrong).await.1["error"],
            "invalid_client"
        );
        let scoped = [client.as_slice(), &[("scope", "native:login")]].concat();
        assert_eq!(
            refresh(&http, &hub, &scoped).await.1["error"],
            "invalid_scope"
        );
        let (status, issued) = refresh(&http, &hub, &client).await;
        assert_eq!(status, reqwest::StatusCode::OK);
        assert_eq!(issued["scope"], format!("source-{REPOSITORY}"));
        assert_eq!(
            claims(issued["access_token"].as_str().unwrap())["identity"],
            ALICE
        );

        // A new image gives the client a new secret with its new sandbox, and the client
        // goes with the instance.
        fixture
            .apply(branch, push('5', ALICE), fixture.prepared("FROM b", None))
            .await
            .unwrap();
        assert_eq!(
            refresh(&http, &hub, &client).await.1["error"],
            "invalid_client"
        );
        let renewed = fixture
            .gateway
            .refresh_material(WORKSPACE, &lore(deployment), "LORE_ACCESS_TOKEN")
            .unwrap();
        let renewed = [
            ("grant_type", "client_credentials"),
            ("client_id", renewed["client_id"].as_str()),
            ("client_secret", renewed["client_secret"].as_str()),
        ];
        assert_eq!(
            refresh(&http, &hub, &renewed).await.0,
            reqwest::StatusCode::OK
        );
        fixture
            .factory
            .remove(REPOSITORY, &branch_name(branch))
            .await
            .unwrap();
        assert_eq!(
            refresh(&http, &hub, &renewed).await.1["error"],
            "invalid_client"
        );
    })
    .await;
}

/// A second repository of the Lore deployment, which only Alice may use.
const SECOND: &str = "fedcba9876543210fedcba9876543210";
/// A person with no Lore assignment.
const CAROL: &str = "https://identity.example#carol";

/// The digest the Hub keeps of a Computer's Lore client secret.
fn secret_digest(secret: &str) -> Sha256Digest {
    Sha256Digest::from_bytes(Sha256::digest(secret.as_bytes()).into())
}

/// The Computer of `owner` with its own Lore client's `secret`, as the beginning of a
/// custody handoff records it. Its provisioning defaults are synthetic: no native
/// workload exists.
async fn computer(store: &HubStore, owner: &str, secret: &str) -> Computer {
    let gateway = json!({"endpoint": "https://gateway.example/", "certificateAuthority": "/unused/ca", "bearerEnvironment": "UNUSED"});
    computer_on(store, owner, secret, gateway).await.0
}

/// [`computer`] provisioned on `gateway`, and its pending handoff.
async fn computer_on(
    store: &HubStore,
    owner: &str,
    secret: &str,
    gateway: serde_json::Value,
) -> (Computer, uuid::Uuid) {
    let provisioning: ComputerProvisionSpec = serde_json::from_value(json!({
        "config": {
            "gateway": gateway,
            "template": {"workspace": "installation", "name": "computer"},
            "policyFile": "/unused/policy", "command": ["/unused/app"],
            "oauthClient": "computer-browser", "profile": "computer", "port": 4096,
            "hubProvider": {"profile": "vv-computer-hub", "credentialKey": "COMPUTER_HUB_REFERENCE"},
            "modelProvider": {"profile": "vv-computer-model", "credentialKey": "DEEPINFRA_API_KEY", "secret": "unused"},
            "loreProvider": {"profile": "vv-lore", "credentialKey": "LORE_ACCESS_TOKEN"}
        },
        "modelSecret": {
            "id": "unused", "source": "env", "purpose": "provider_api_key",
            "locator": "UNUSED_FIXTURE_KEY", "owner": {"kind": "hub"}, "metadata": {}
        },
        "hubUrl": "https://hub.example/mcp/computer",
        "backend": "kubernetes",
        "policy": [],
        "template": []
    }))
    .unwrap();
    let computer = store
        .ensure_computer(
            &TenantId::parse("local").unwrap(),
            &PrincipalId::parse(owner).unwrap(),
            &provisioning,
        )
        .await
        .unwrap();
    let handoff = store
        .begin_computer_handoff(&computer, &secret_digest(secret))
        .await
        .unwrap();
    (computer, handoff)
}

#[tokio::test]
async fn a_computers_lore_token_is_its_owners_login_or_one_repositorys() {
    bounded(async {
        let _ = veoveo_hub_sdk::tls::install();
        let fixture = Fixture::start(json!(null)).await;
        let installation = tempfile::tempdir().unwrap();
        let hub = hub::Hub::start_with(
            installation.path(),
            &fixture.db,
            Duration::from_secs(60),
            &[],
            |config| {
                native_section(config);
                config["lore"]["repositories"].as_array_mut().unwrap().push(
                    json!({"deployment": "source", "id": SECOND, "tenant": "local", "title": "Second"}),
                );
                config["lore"]["assignments"].as_array_mut().unwrap().push(json!({
                    "deployment": "source", "repository": SECOND, "tenant": "local",
                    "principal": ALICE, "actions": ["owner"]
                }));
            },
        )
        .await;
        let store = HubStore::new(fixture.db.a.clone());
        let http = reqwest::Client::new();
        let request = |client: &str, secret: &str| {
            [
                ("grant_type", "client_credentials".to_owned()),
                ("client_id", client.to_owned()),
                ("client_secret", secret.to_owned()),
            ]
        };
        let issue = async |client: &str, secret: &str, extra: &[(&str, &str)]| {
            let pairs = request(client, secret);
            let mut form = pairs
                .iter()
                .map(|(name, value)| (*name, value.as_str()))
                .collect::<Vec<_>>();
            form.extend_from_slice(extra);
            refresh(&http, &hub, &form).await
        };
        let alice = computer(&store, ALICE, "alice-secret").await;
        let bob = computer(&store, BOB, "bob-secret").await;
        let carol = computer(&store, CAROL, "carol-secret").await;
        let purpose = "https://veoveo.ai/claims/token-purpose";

        // Without a scope: the owner's login token, which names them and carries no
        // repository.
        let (status, issued) = issue(&alice.native_name(), "alice-secret", &[]).await;
        assert_eq!(status, reqwest::StatusCode::OK, "{issued}");
        assert_eq!(issued["scope"], "native:login offline_access");
        let token = claims(issued["access_token"].as_str().unwrap());
        assert_eq!(token["identity"], ALICE);
        assert_eq!(token["aud"], NATIVE_RESOURCE);
        assert_eq!(token["root_domains"], json!(["lore.internal"]));
        assert_eq!(token["resources"], json!([]));
        assert_eq!(token[purpose], "login");

        // With a repository's scope: that repository's token, with the owner's actions on
        // it, and only that repository.
        for (id, permission) in [(REPOSITORY, json!([])), (SECOND, json!(["owner"]))] {
            let scope = format!("source-{id}");
            let (status, issued) =
                issue(&alice.native_name(), "alice-secret", &[("scope", &scope)]).await;
            assert_eq!(status, reqwest::StatusCode::OK, "{issued}");
            assert_eq!(issued["scope"], scope);
            let token = claims(issued["access_token"].as_str().unwrap());
            assert_eq!(token["identity"], ALICE);
            assert_eq!(
                token["resources"],
                json!([{"resource_id": id, "permission": permission}])
            );
            assert_eq!(token[purpose], "resource");
        }
        let second = format!("source-{SECOND}");
        let (status, refused) =
            issue(&bob.native_name(), "bob-secret", &[("scope", &second)]).await;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
        assert_eq!(
            refused["error"], "invalid_scope",
            "a repository the owner holds no grant on"
        );

        // An owner without assignments still gets their login token.
        let (status, issued) = issue(&carol.native_name(), "carol-secret", &[]).await;
        assert_eq!(status, reqwest::StatusCode::OK, "{issued}");
        let token = claims(issued["access_token"].as_str().unwrap());
        assert_eq!(token["identity"], CAROL);
        assert_eq!(token["resources"], json!([]));
        assert_eq!(token[purpose], "login");

        // The client authenticates with its own secret and requests nothing else.
        for (client, secret) in [
            (alice.native_name(), "another-secret"),
            (alice.native_name(), "bob-secret"),
        ] {
            assert_eq!(
                issue(&client, secret, &[]).await.1["error"],
                "invalid_client"
            );
        }
        let alice_client = alice.native_name();
        for scope in [
            "native:login".to_owned(),
            format!("source-{REPOSITORY} source-{SECOND}"),
            REPOSITORY.to_owned(),
        ] {
            let (_, scoped) = issue(&alice_client, "alice-secret", &[("scope", &scope)]).await;
            assert_eq!(scoped["error"], "invalid_scope", "{scope}");
        }
        let targeted = issue(&alice_client, "alice-secret", &[("resource", NATIVE_RESOURCE)]);
        assert_eq!(targeted.await.1["error"], "invalid_target");

        // A later handoff revokes the earlier secret.
        store
            .begin_computer_handoff(&alice, &secret_digest("alice-renewed"))
            .await
            .unwrap();
        assert_eq!(
            issue(&alice_client, "alice-secret", &[]).await.1["error"],
            "invalid_client"
        );
        assert_eq!(
            issue(&alice_client, "alice-renewed", &[]).await.0,
            reqwest::StatusCode::OK
        );

        // An instance's client and a Computer's are never taken for each other.
        fixture
            .gateway
            .set_token_url(format!("{}/oauth/token", hub.base));
        fixture
            .apply("dev/alice/y", push('1', ALICE), fixture.prepared("FROM a", None))
            .await
            .unwrap();
        let deployment = fixture.status("dev/alice/y").await.unwrap().deployment;
        let material = fixture
            .gateway
            .refresh_material(
                WORKSPACE,
                &format!("{}-lore", sandbox_name(deployment)),
                "LORE_ACCESS_TOKEN",
            )
            .unwrap();
        let instance = deployment.to_string();
        assert_eq!(
            issue(&instance, "alice-renewed", &[]).await.1["error"],
            "invalid_client"
        );
        assert_eq!(
            issue(&alice_client, &material["client_secret"], &[]).await.1["error"],
            "invalid_client"
        );
        let (status, issued) = issue(&instance, &material["client_secret"], &[]).await;
        assert_eq!(status, reqwest::StatusCode::OK, "{issued}");
        assert_eq!(issued["scope"], format!("source-{REPOSITORY}"));
        assert_eq!(
            claims(issued["access_token"].as_str().unwrap())["resources"],
            json!([{"resource_id": REPOSITORY, "permission": []}])
        );
    })
    .await;
}

/// The answer to a repository creation by `caller` with `body`.
async fn create_repository(
    http: &reqwest::Client,
    hub: &hub::Hub,
    caller: &str,
    body: serde_json::Value,
) -> (reqwest::StatusCode, serde_json::Value) {
    let token = hub.access_token(http, hub.caller(caller)).await;
    let response = http
        .post(format!("{}/lore/repositories", hub.base))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .unwrap();
    (response.status(), response.json().await.unwrap())
}

#[tokio::test]
async fn a_person_creates_a_repository_and_owns_it_at_once() {
    bounded(async {
        let _ = veoveo_hub_sdk::tls::install();
        let fixture = Fixture::start(json!(null)).await;
        let installation = tempfile::tempdir().unwrap();
        // The Hub trusts the fake Lore's authority as its platform roots.
        let (lore, lore_endpoint, lore_authority) = lore::FakeLore::serve().await;
        let lore_authority_file = installation.path().join("lore-ca.pem");
        std::fs::write(&lore_authority_file, lore_authority).unwrap();
        let hub_directory = installation.path().join("hub");
        std::fs::create_dir(&hub_directory).unwrap();
        let endpoint_text = lore_endpoint.to_string();
        let hub = hub::Hub::start_with(
            &hub_directory,
            &fixture.db,
            Duration::from_secs(60),
            &[("SSL_CERT_FILE", lore_authority_file.display().to_string())],
            |config| {
                native_section(config);
                config["lore"]["deployments"][0]["endpoint"] = json!(endpoint_text);
                // Lore names a repository to its auth service as `urc-<id>`, the installation's
                // resource-ID template.
                config["lore"]["deployments"][0]["resourceIdTemplate"] = json!("urc-{id}");
            },
        )
        .await;
        // Lore tells the Hub of each repository it creates, as Lore whose catalog lists
        // from the Hub does.
        lore.tell(&hub.base);
        let issuer = hub.control_plane().await["authorizationServers"][0]["issuer"]
            .as_str()
            .unwrap()
            .to_owned();
        let member = format!("{issuer}#acceptance-member");
        let store = HubStore::new(fixture.db.a.clone());
        let computer = computer(&store, &member, "member-secret").await;
        let http = reqwest::Client::new();

        // A person creates a repository: Lore records them as its creator and tells the Hub,
        // which registers it as theirs, and the Hub answers once the revision is active, so
        // the repository's next token their Computer's client obtains holds it as theirs.
        let (status, created) =
            create_repository(&http, &hub, "member", json!({"name": "alpha"})).await;
        assert_eq!(status, reqwest::StatusCode::CREATED, "{created}");
        let id = created["id"].as_str().unwrap().to_owned();
        assert_eq!(created["name"], "alpha");
        assert_eq!(created["remote"], format!("{lore_endpoint}/{id}"));
        assert_eq!(lore.creator(&id), Some(member.clone()));
        let token = &lore.tokens()[0];
        assert_eq!(token["identity"], member);
        assert_eq!(
            token["resources"],
            json!([]),
            "a login token carries no repository"
        );
        let (status, issued) = refresh(
            &http,
            &hub,
            &[
                ("grant_type", "client_credentials"),
                ("client_id", &computer.native_name()),
                ("client_secret", "member-secret"),
                ("scope", &format!("source-{id}")),
            ],
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::OK, "{issued}");
        assert_eq!(
            claims(issued["access_token"].as_str().unwrap())["resources"],
            json!([{"resource_id": format!("urc-{id}"), "permission": ["write", "owner"]}])
        );
        let owners = |plane: &serde_json::Value, id: &str| {
            plane["lore"]["assignments"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|a| a["repository"] == id)
                .map(|a| {
                    (
                        a["principal"].as_str().unwrap().to_owned(),
                        a["actions"].clone(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let plane = hub.control_plane().await;
        assert_eq!(
            owners(&plane, &id),
            [(member.clone(), json!(["write", "owner"]))]
        );

        // Another person cannot claim it through its ID, and owns nothing of it.
        let (status, refused) =
            create_repository(&http, &hub, "admin", json!({"name": "alpha", "id": id})).await;
        assert_eq!(status, reqwest::StatusCode::CONFLICT, "{refused}");
        assert_eq!(
            refused["type"],
            "https://veoveo.ai/problems/repository-claimed"
        );
        assert_eq!(
            owners(&hub.control_plane().await, &id),
            [(member.clone(), json!(["write", "owner"]))]
        );

        // Its creator calling again changes nothing.
        let (status, again) =
            create_repository(&http, &hub, "member", json!({"name": "alpha", "id": id})).await;
        assert_eq!(
            (status, again["id"].clone()),
            (reqwest::StatusCode::OK, json!(id))
        );

        // A repository Lore holds as the caller's creation but nobody registered, as
        // after a publication that failed, registers with its ID; another person's
        // does not.
        let unregistered = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
        lore.seed(unregistered, "beta", &member);
        let (status, refused) = create_repository(
            &http,
            &hub,
            "admin",
            json!({"name": "beta", "id": unregistered}),
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::CONFLICT, "{refused}");
        let (status, registered) = create_repository(
            &http,
            &hub,
            "member",
            json!({"name": "beta", "id": unregistered}),
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::CREATED, "{registered}");
        assert_eq!(
            owners(&hub.control_plane().await, unregistered),
            [(member.clone(), json!(["write", "owner"]))]
        );

        // Lore refuses a name another repository holds.
        let (status, taken) =
            create_repository(&http, &hub, "member", json!({"name": "alpha"})).await;
        assert_eq!(status, reqwest::StatusCode::CONFLICT, "{taken}");
        assert_eq!(
            taken["type"],
            "https://veoveo.ai/problems/repository-exists"
        );
    })
    .await;
}

#[tokio::test]
async fn an_instance_gets_only_the_requested_providers_granted_to_its_repository() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        // The installation's providers exist in the factory workspace; a branch only
        // requests them.
        fixture.gateway.add_provider(WORKSPACE, "vv-factory-model");
        let (factory, _live) = fixture.with_providers(json!([
            {"provider": "vv-factory-model", "repositories": [REPOSITORY]},
            {"provider": "vv-factory-mail", "repositories": ["fedcba9876543210fedcba9876543210"]},
        ]));
        let requesting = |providers: Option<&str>| {
            let mut prepared = fixture.prepared("FROM a", None);
            prepared.providers = providers.map(str::to_owned);
            prepared
        };
        let attached = |deployment| {
            let mut providers = fixture.sandbox(deployment).unwrap().spec.unwrap().providers;
            providers.sort();
            providers
        };
        let request = "providers: [vv-factory-model, vv-factory-mail, vv-factory-search]\n";
        factory
            .apply(
                REPOSITORY,
                &branch_name(BASE),
                push('1', "alice"),
                requesting(Some(request)),
            )
            .await
            .unwrap();
        let status = fixture.status(BASE).await.unwrap();
        let deployment = status.deployment;
        let name = sandbox_name(deployment);
        // Granted to another repository or to none: named in the status, not attached.
        assert_eq!(
            status.ungranted_providers,
            ["vv-factory-mail", "vv-factory-search"]
        );
        assert_eq!(
            attached(deployment),
            [
                format!("{name}-lore"),
                format!("{name}-registration"),
                "vv-factory-model".into()
            ]
        );
        let ready = async || {
            fixture
                .gateway
                .set_phase(WORKSPACE, &name, p::SandboxPhase::Ready);
            served(&fixture.db.a, deployment).await;
            fixture.gateway.take_calls();
        };
        ready().await;

        // The same request again restarts the sandbox; dropping the request replaces it,
        // as a changed policy does, and clears the status.
        factory
            .apply(
                REPOSITORY,
                &branch_name(BASE),
                push('2', "alice"),
                requesting(Some(request)),
            )
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        assert!(
            !calls
                .iter()
                .any(|call| matches!(call, Call::CreateSandbox(_))),
            "an unchanged request restarts: {calls:?}"
        );
        ready().await;
        factory
            .apply(
                REPOSITORY,
                &branch_name(BASE),
                push('3', "alice"),
                requesting(None),
            )
            .await
            .unwrap();
        let calls = fixture.gateway.take_calls();
        assert!(
            calls
                .iter()
                .any(|call| matches!(call, Call::CreateSandbox(_))),
            "a changed request replaces the sandbox: {calls:?}"
        );
        assert_eq!(
            attached(deployment),
            [format!("{name}-lore"), format!("{name}-registration")]
        );
        assert!(
            fixture
                .status(BASE)
                .await
                .unwrap()
                .ungranted_providers
                .is_empty()
        );

        // A request that is not the file's form fails the push and leaves the sandbox.
        let failed = factory
            .apply(
                REPOSITORY,
                &branch_name(BASE),
                push('4', "alice"),
                requesting(Some("providers: [Not-A-Label]\n")),
            )
            .await;
        assert!(failed.is_err());
        assert_eq!(
            fixture.status(BASE).await.unwrap().failed.unwrap().stage,
            Stage::Create
        );
    })
    .await;
}

#[tokio::test]
async fn a_memory_override_applies_only_to_that_branch_on_the_next_push() {
    bounded(async {
        const OTHER: &str = "fedcba9876543210fedcba9876543210";
        let fixture = Fixture::start(json!(null)).await;
        let mut common = factory_template("", "", LORE_IMAGE);
        common.spec.as_mut().unwrap().driver_config =
            Some(driver_config_with_limits(LORE_IMAGE, Some("8Gi")));
        fixture.gateway.set_template(TEMPLATE_WORKSPACE, common);

        let (factory, live) = fixture.with_providers(json!([]));
        let push_to = async |repository: &str, branch: &str, revision: char| {
            factory
                .apply(
                    repository,
                    &branch_name(branch),
                    push(revision, "alice"),
                    fixture.prepared("FROM a", None),
                )
                .await
                .unwrap();
            factory
                .status(repository, &branch_name(branch), Duration::ZERO)
                .await
                .unwrap()
                .unwrap()
                .deployment
        };
        let assert_shape = |deployment, memory| {
            let template = fixture
                .sandbox(deployment)
                .unwrap()
                .spec
                .unwrap()
                .template
                .unwrap();
            assert!(template.resources.is_none());
            assert_eq!(
                template.driver_config,
                Some(driver_config_with_limits(LORE_IMAGE, Some(memory)))
            );
        };

        let assigned = push_to(REPOSITORY, BASE, '1').await;
        assert_shape(assigned, "8Gi");

        let mut plane = fixture.granting(json!([])).control_plane().clone();
        plane.factory.as_mut().unwrap().resource_overrides = serde_json::from_value(json!([{
            "repository": REPOSITORY,
            "branch": BASE,
            "memory": "16Gi",
        }]))
        .unwrap();
        live.replace(Arc::new(
            HubCatalog::from_control_plane(plane, catalog_admission::binding()).unwrap(),
        ))
        .unwrap();

        assert_shape(assigned, "8Gi");
        assert_eq!(push_to(REPOSITORY, BASE, '2').await, assigned);
        assert_shape(assigned, "16Gi");
        assert_shape(push_to(REPOSITORY, "other", '1').await, "8Gi");
        assert_shape(push_to(OTHER, BASE, '1').await, "8Gi");

        let link = veoveo_hub_sdk::hub::LinkName::parse("example").unwrap();
        factory
            .apply_runner(
                REPOSITORY,
                &branch_name(BASE),
                push('2', "alice"),
                fixture.prepared("FROM a", None),
                factory::RunnerPush {
                    link: factory::Link {
                        name: link.clone(),
                        repository: OTHER.into(),
                        tracked: factory::TrackedBranch {
                            id: OTHER.into(),
                            name: BASE.into(),
                        },
                    },
                    linked: push('1', "alice"),
                    prepared: factory::LinkedPrepared::default(),
                    own: factory::OwnTree {
                        digest: "a".repeat(64),
                        entries: vec!["openshell".into()],
                    },
                },
            )
            .await
            .unwrap();
        let runner = factory
            .runner_status(REPOSITORY, &branch_name(BASE), &link, Duration::ZERO)
            .await
            .unwrap()
            .unwrap()
            .deployment;
        assert_shape(runner, "8Gi");

        live.replace(fixture.granting(json!([]))).unwrap();
        assert_eq!(push_to(REPOSITORY, BASE, '3').await, assigned);
        assert_shape(assigned, "8Gi");
    })
    .await;
}

#[tokio::test]
async fn a_grant_published_while_the_hub_runs_applies_at_the_next_push() {
    bounded(async {
        let fixture = Fixture::start(json!(null)).await;
        fixture.gateway.add_provider(WORKSPACE, "vv-factory-model");
        let (factory, live) = fixture.with_providers(json!([]));
        let base = branch_name(BASE);
        let push_requesting = |revision: char| {
            let mut prepared = fixture.prepared("FROM a", None);
            prepared.providers = Some("providers: [vv-factory-model]\n".to_owned());
            factory.apply(REPOSITORY, &base, push(revision, "alice"), prepared)
        };
        let attached = |deployment| {
            fixture
                .sandbox(deployment)
                .unwrap()
                .spec
                .unwrap()
                .providers
                .contains(&"vv-factory-model".to_owned())
        };

        // Nothing grants the provider yet: the instance runs without it.
        push_requesting('1').await.unwrap();
        let status = fixture.status(BASE).await.unwrap();
        let deployment = status.deployment;
        assert_eq!(status.ungranted_providers, ["vv-factory-model"]);
        assert!(!attached(deployment));

        // The installation publishes a grant to the repository: the next push attaches
        // the provider, with the same Hub.
        live.replace(fixture.granting(json!([
            {"provider": "vv-factory-model", "repositories": [REPOSITORY]},
        ])))
        .unwrap();
        push_requesting('2').await.unwrap();
        assert!(
            fixture
                .status(BASE)
                .await
                .unwrap()
                .ungranted_providers
                .is_empty()
        );
        assert!(attached(deployment));

        // Withdrawn, the grant leaves the next push without it.
        live.replace(fixture.granting(json!([]))).unwrap();
        push_requesting('3').await.unwrap();
        assert_eq!(
            fixture.status(BASE).await.unwrap().ungranted_providers,
            ["vv-factory-model"]
        );
        assert!(!attached(deployment));
    })
    .await;
}
