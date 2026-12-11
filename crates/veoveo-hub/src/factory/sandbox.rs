//! The OpenShell sandbox of one instance: its name, providers, policy, size and driver
//! configuration and the fixed start command, as the Hub creates it.
use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result, ensure};
use openshell_sdk::raw::proto as p;
use prost_types::{Struct, Value, value::Kind};
use veoveo_types::DeploymentId;

use super::Source;
use crate::{control_plane::FactoryConfiguration, execution::BranchName};

/// The name of the instance's sandbox: the last two groups of its deployment ID, which
/// hold the UUID's random bits. OpenShell routes sandbox names of at most 19 bytes.
pub fn sandbox_name(deployment: DeploymentId) -> String {
    let id = deployment.as_uuid().to_string();
    id[id.len() - 17..].to_owned()
}

/// The provider that carries the instance's registration token into its sandbox.
pub(super) fn registration_provider(sandbox: &str) -> String {
    format!("{sandbox}-registration")
}

/// The provider that carries the instance's Lore access into its sandbox: a token the
/// gateway refreshes with the instance's own client, for the instance's latest pusher.
pub(super) fn lore_provider(sandbox: &str) -> String {
    format!("{sandbox}-lore")
}

/// The providers the instance's sandbox attaches: its registration provider and its Lore
/// provider.
pub(super) fn providers(sandbox: &str) -> Vec<String> {
    vec![registration_provider(sandbox), lore_provider(sandbox)]
}

/// The most providers a revision may request.
const MAX_REQUESTED_PROVIDERS: usize = 16;

/// The revision's `openshell/providers.yaml`: `providers`, a list of the installation's
/// provider names, each a lowercase DNS label, at most 16 and each once. No file requests
/// none.
pub(super) fn requested_providers(file: Option<&str>) -> Result<Vec<String>> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Requested {
        #[serde(default)]
        providers: Vec<String>,
    }
    let Some(file) = file else {
        return Ok(Vec::new());
    };
    let requested: Requested = serde_yaml::from_str(file).map_err(|error| {
        anyhow::anyhow!("the repository's openshell/providers.yaml is invalid: {error}")
    })?;
    let mut seen = std::collections::BTreeSet::new();
    ensure!(
        requested.providers.len() <= MAX_REQUESTED_PROVIDERS
            && requested.providers.iter().all(|name| {
                (1..=63).contains(&name.len())
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    && !name.starts_with('-')
                    && !name.ends_with('-')
                    && seen.insert(name.as_str())
            }),
        "the repository's openshell/providers.yaml names at most {MAX_REQUESTED_PROVIDERS} providers, each a lowercase DNS label, once"
    );
    Ok(requested.providers)
}

/// Every provider the instance's sandbox attaches: its own and the granted ones.
fn attached(sandbox: &str, source: &Source) -> Vec<String> {
    let mut attached = providers(sandbox);
    attached.extend(source.providers.iter().cloned());
    attached
}

/// The server setting the registration profile carries the instance's token in.
pub(super) const REGISTRATION_SECRET: &str = "VEOVEO_REGISTRATION_SECRET";

/// The variable the Lore profile carries the placeholder of the instance's Lore token
/// in, which Lore's command line reads as its access token. The gateway refreshes the
/// credential of this key.
pub(super) const LORE_TOKEN: &str = "LORE_ACCESS_TOKEN";

/// Lore's command line, from the installation's Lore image, which the Hub's sandbox and
/// every factory sandbox mount read-only at `/opt/veoveo/lore`. The path is the
/// installation's contract; no image the Hub builds or runs carries Lore.
pub const LORE: &str = "/opt/veoveo/lore/usr/local/bin/lore";

/// The variable Lore's command line reads its identity from. Lore requires an identity
/// with a token it cannot read, such as the provider's placeholder. That identity only
/// names the checkout's local user, and the Lore server authorizes the token alone, so
/// the instance names itself.
pub(super) const LORE_IDENTITY: &str = "LORE_IDENTITY";

/// The variable that names the revision the Hub applied, which every start syncs: an
/// instance's branch revision, or a runner's parent revision.
pub(super) const REVISION: &str = "VEOVEO_REVISION";

/// The variable that names the tracked branch's revision the Hub applied to a runner,
/// which every start of the runner syncs its linked checkout to.
pub(super) const LINKED_REVISION: &str = "VEOVEO_LINKED_REVISION";

/// Seconds a Lore step of a start command may run before `timeout` ends it, so a step whose
/// request is never answered, such as one sent while Lore is still starting after a reboot,
/// fails the start and the restart policy `always` runs it again.
pub(super) const LORE_STEP_SECONDS: u32 = 120;

/// Seconds after [`LORE_STEP_SECONDS`] before `timeout` kills a step that is still running.
pub(super) const LORE_STEP_KILL_SECONDS: u32 = 10;

/// Lore's command line under `timeout`, as every Lore step of a start command runs it.
fn bounded_lore() -> String {
    format!("timeout -k {LORE_STEP_KILL_SECONDS} {LORE_STEP_SECONDS} {LORE}")
}

/// The script of the fixed start command, run on every start of the sandbox. The first
/// start clones the branch onto the sandbox's persistent disk; every start then resets the
/// checkout to the revision the Hub applied, [`REVISION`] in its environment, keeping what
/// `.loreignore` lists, such as build output, and replaces itself with the branch's own
/// program, which builds and serves it. `$1` is the repository and `$2` the branch.
///
/// Lore runs from [`LORE`], each step bounded by [`bounded_lore`], with the Lore provider's
/// placeholder as its access token, from
/// the sandbox's environment, which the gateway replaces with the real token in Lore's
/// requests. The sync finishes only when Lore serves the revision, even one the checkout
/// already holds; otherwise the step fails or its bound ends it, and the restart policy
/// runs the start again.
pub(super) fn start_script() -> String {
    let lore = bounded_lore();
    format!(
        r#"set -e
[ -d /sandbox/src/.lore ] || {lore} clone "$1" /sandbox/src --branch "$2"
cd /sandbox/src
{lore} sync --reset "$2@${REVISION}"
exec ./openshell/run"#
    )
}

/// The fixed start command: [`start_script`] with the repository and the branch.
pub(super) fn start_command(repository: &url::Url, branch: &BranchName) -> Vec<String> {
    vec![
        "/bin/sh".into(),
        "-c".into(),
        start_script(),
        "factory".into(),
        repository.to_string(),
        branch.to_string(),
    ]
}

/// The fixed start command of a runner's sandbox. It checks the parent repository's branch
/// out at `/sandbox/src` under a view that includes only the revision's own top-level
/// entries and leaves out everything else at the top level, its links among them, so Lore
/// reaches none of the linked repositories through the parent and a link added later is
/// left out without changing the command; every start writes the view again. The first start clones the linked repository
/// at the branch the runner's link tracks into `/sandbox/link`; every start then resets that
/// checkout to the tracked branch's revision the Hub applied, [`LINKED_REVISION`], and the
/// parent's to its revision, [`REVISION`], and
/// replaces itself with the parent's program, which reads the linked repository from
/// `/sandbox/link` and finds the tracked branch's ID in `VEOVEO_TRACKED_BRANCH`, where a
/// person pushes a change. `$1` is the parent repository, `$2` the branch, `$3` the linked
/// repository, `$4` the tracked branch's ID, and the rest the own top-level entries to
/// include.
pub(super) fn runner_start_command(
    repository: &url::Url,
    branch: &BranchName,
    linked: &url::Url,
    tracked: &str,
    entries: &[String],
) -> Vec<String> {
    let mut command = vec![
        "/bin/sh".into(),
        "-c".into(),
        runner_start_script(),
        "runner".into(),
        repository.to_string(),
        branch.to_string(),
        linked.to_string(),
        tracked.to_owned(),
    ];
    command.extend(entries.iter().cloned());
    command
}

/// The script of [`runner_start_command`].
pub(super) fn runner_start_script() -> String {
    let lore = bounded_lore();
    format!(
        r#"set -e
parent=$1 branch=$2 linked=$3 tracked=$4
shift 4
view() {{ printf '/*\n'; for entry in "$@"; do printf '!/%s\n' "$entry"; done; }}
if [ -d /sandbox/src/.lore ]; then
  view "$@" > /sandbox/src/.lore/view
else
  view "$@" > /sandbox/.view
  {lore} clone "$parent" /sandbox/src --branch "$branch" --view /sandbox/.view
fi
[ -d /sandbox/link/.lore ] || {lore} clone "$linked" /sandbox/link --branch "$tracked"
cd /sandbox/link
{lore} sync --reset "$tracked@${LINKED_REVISION}"
cd /sandbox/src
{lore} sync --reset "$branch@${REVISION}"
export VEOVEO_TRACKED_BRANCH="$tracked"
exec ./openshell/run"#
    )
}

/// Whether the sandbox runs the start script the Hub gives it now, an instance's or a
/// runner's: its start command without the arguments, which name the instance. A Hub
/// release that changes the script brings every sandbox to it.
pub(super) fn runs_current_script(sandbox: &p::Sandbox, runner: bool) -> bool {
    let current = if runner {
        runner_start_script()
    } else {
        start_script()
    };
    sandbox
        .spec
        .as_ref()
        .and_then(|spec| spec.command.get(2))
        .is_some_and(|script| *script == current)
}

/// What the installation's factory template gives every instance's sandbox: its size
/// as Kubernetes limits and its driver configuration, as OpenShell records them in the
/// sandbox's spec. The branch gives the image and the Hub the environment.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Shape {
    resources: Option<Struct>,
    driver_config: Option<Struct>,
}

impl Shape {
    /// The shared template's portable limits and driver configuration. A memory override
    /// replaces only the already configured Kubernetes agent limit. The Hub creates
    /// sandboxes inline because a create that names a template cannot set its own image.
    pub(super) fn of(template: &p::SandboxWorkloadTemplate, memory: Option<&str>) -> Result<Self> {
        let spec = template.spec.as_ref().context("it has no spec")?;
        let workload = spec.workload.clone().unwrap_or_default();
        let resources = workload.resources.unwrap_or_default();
        ensure!(
            workload.image.is_empty() && workload.environment.is_empty() && resources.gpu.is_none(),
            "it may set only CPU, memory and driver configuration: the Hub gives each instance its \
             image and environment, and a GPU is not available to instances"
        );
        let mut driver_config = spec.driver_config.clone();
        if let Some(memory) = memory {
            ensure!(
                resources.memory.is_empty(),
                "an overridden memory limit requires leaving portable workload memory unset"
            );
            let driver = driver_config
                .as_mut()
                .context("a memory override needs a Kubernetes agent memory limit in the driver configuration")?;
            override_agent_memory_limit(driver, memory)?;
        }
        Ok(Self {
            resources: limits(&resources.cpu, &resources.memory),
            driver_config,
        })
    }
}

/// Replace one existing limit. OpenShell's Kubernetes driver fills absent quantities
/// from this map. Leaving portable memory unset preserves the configured agent request.
fn override_agent_memory_limit(driver: &mut Struct, memory: &str) -> Result<()> {
    let required =
        "a memory override needs a Kubernetes agent memory limit in the driver configuration";
    let mut limits = driver;
    for key in ["kubernetes", "containers", "agent", "resources", "limits"] {
        let Some(Kind::StructValue(table)) = limits
            .fields
            .get_mut(key)
            .and_then(|value| value.kind.as_mut())
        else {
            anyhow::bail!("{required}");
        };
        limits = table;
    }
    let Some(Kind::StringValue(limit)) = limits
        .fields
        .get_mut("memory")
        .and_then(|value| value.kind.as_mut())
    else {
        anyhow::bail!("{required}");
    };
    *limit = memory.into();
    Ok(())
}

/// The URL the Hub reaches the instance's server at, through native forwarding to the
/// sandbox's loopback port.
pub(super) fn public_base_url(sandbox: &str, port: u16) -> String {
    format!("http://{sandbox}.internal:{port}")
}

/// The base policy with a repository's own network rules added. A repository adds rules
/// under names of its own and changes nothing else.
pub(super) fn policy(
    base: &p::sandbox::v1::SandboxPolicy,
    repository: Option<&str>,
) -> Result<p::sandbox::v1::SandboxPolicy> {
    policies(base, &[("repository", repository)])
}

/// The base policy with the network rules of each repository's `openshell/policy.yaml`
/// added in turn, each named by whose it is: a runner's parent repository's, then its
/// linked repository's. Each adds rules under names of its own and changes nothing else.
pub(super) fn policies(
    base: &p::sandbox::v1::SandboxPolicy,
    repositories: &[(&str, Option<&str>)],
) -> Result<p::sandbox::v1::SandboxPolicy> {
    let mut policy = base.clone();
    let mut owners = HashMap::new();
    for (whose, repository) in repositories {
        let Some(repository) = repository else {
            continue;
        };
        if *whose == "linked repository" {
            check_linked_policy(repository)?;
        }
        let own = openshell_policy::parse_sandbox_policy(repository).map_err(|error| {
            anyhow::anyhow!("the {whose}'s openshell/policy.yaml is invalid: {error}")
        })?;
        ensure!(
            own.filesystem.is_none()
                && own.landlock.is_none()
                && own.process.is_none()
                && own.network_middlewares.is_empty(),
            "the {whose}'s openshell/policy.yaml may only add network policies"
        );
        for (name, rule) in own.network_policies {
            if policy.network_policies.contains_key(&name) {
                let owner = owners.get(&name).copied().unwrap_or("installation");
                anyhow::bail!(
                    "the {whose}'s openshell/policy.yaml redefines the {owner}'s network policy `{name}`"
                );
            }
            owners.insert(name.clone(), *whose);
            policy.network_policies.insert(name, rule);
        }
    }
    openshell_policy::validate_and_canonicalize_sandbox_policy(policy)
        .map_err(|error| anyhow::anyhow!("the factory sandbox policy is invalid: {error}"))
}

/// Where a runner's linked repository is checked out. What lies there is content the
/// parent's program reads, never a program of its own.
pub const LINKED_CHECKOUT: &str = "/sandbox/link";

/// Refuse a linked repository's `openshell/policy.yaml` whose network rules name any
/// program under [`LINKED_CHECKOUT`]: a binary path or glob, as OpenShell matches it
/// segment by segment, that can match `/sandbox/link` or a path below it. With the base
/// policy's rules for the Hub and the database naming `/sandbox/src` alone, no rule a
/// runner has admits a program under `/sandbox/link` as its own.
pub fn check_linked_policy(policy: &str) -> Result<()> {
    let own = openshell_policy::parse_sandbox_policy(policy).map_err(|error| {
        anyhow::anyhow!("the linked repository's openshell/policy.yaml is invalid: {error}")
    })?;
    for (name, rule) in &own.network_policies {
        for binary in &rule.binaries {
            ensure!(
                !names_linked_program(&binary.path),
                "the linked repository's openshell/policy.yaml network policy `{name}` names \
                 the program `{}`, which can lie under {LINKED_CHECKOUT}: a linked \
                 repository is content, so its rules name programs of the image, such as \
                 /usr/local/bin/node, or the parent's under /sandbox/src, and nothing that \
                 could match {LINKED_CHECKOUT}",
                binary.path
            );
        }
    }
    Ok(())
}

/// Whether `pattern`, a binary path or a glob of `*`, `?`, `**`, classes and
/// alternatives with `/` as its separator, can match [`LINKED_CHECKOUT`] or a path
/// below it. A segment this cannot read exactly is taken to match.
fn names_linked_program(pattern: &str) -> bool {
    let checkout = LINKED_CHECKOUT.split('/').collect::<Vec<_>>();
    let segments = pattern.split('/').collect::<Vec<_>>();
    for (index, prefix) in checkout.iter().enumerate() {
        let Some(segment) = segments.get(index) else {
            // The pattern ends above the checkout: it names no path below it.
            return false;
        };
        if segment.contains("**") {
            return true;
        }
        if !segment_matches(segment, prefix) {
            return false;
        }
    }
    true
}

/// Whether one glob segment can match the literal segment `value`.
fn segment_matches(segment: &str, value: &str) -> bool {
    if segment.contains(['[', '{', '\\']) {
        return true;
    }
    fn matches(pattern: &[u8], value: &[u8]) -> bool {
        match (pattern.first(), value.first()) {
            (None, None) => true,
            (Some(b'*'), _) => {
                matches(&pattern[1..], value)
                    || (!value.is_empty() && matches(pattern, &value[1..]))
            }
            (Some(b'?'), Some(_)) => matches(&pattern[1..], &value[1..]),
            (Some(expected), Some(actual)) if expected == actual => {
                matches(&pattern[1..], &value[1..])
            }
            _ => false,
        }
    }
    matches(segment.as_bytes(), value.as_bytes())
}

/// The create request of the instance's sandbox.
pub(super) fn create_request(
    config: &FactoryConfiguration,
    deployment: DeploymentId,
    branch: &BranchName,
    source: &Source,
) -> p::CreateSandboxRequest {
    let name = sandbox_name(deployment);
    p::CreateSandboxRequest {
        workspace_scope: super::scope(&config.workspace),
        name: name.clone(),
        spec: Some(p::SandboxSpec {
            environment: environment(config, deployment, source),
            template: Some(p::SandboxTemplate {
                image: source.image.as_str().into(),
                resources: source.shape.resources.clone(),
                driver_config: source.shape.driver_config.clone(),
                ..Default::default()
            }),
            policy: Some(source.policy.clone()),
            providers: attached(&name, source),
            command: source.command(branch),
            restart_policy: p::SandboxRestartPolicy::Always as i32,
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// The sandbox's environment, as creation sets it and every update replaces it: the
/// instance's identity and address, and the revisions the Hub applied, which its start
/// syncs.
fn environment(
    config: &FactoryConfiguration,
    deployment: DeploymentId,
    source: &Source,
) -> HashMap<String, String> {
    let name = sandbox_name(deployment);
    let mut environment = HashMap::from([
        ("VEOVEO_DEPLOYMENT_ID".into(), deployment.to_string()),
        (LORE_IDENTITY.into(), deployment.to_string()),
        (
            "VEOVEO_PUBLIC_BASE_URL".into(),
            public_base_url(&name, config.port),
        ),
        ("VEOVEO_PORT".into(), config.port.to_string()),
        ("VEOVEO_HUB_ISSUER".into(), config.hub_issuer.to_string()),
        (REVISION.into(), source.revision.to_string()),
    ]);
    if let Some(runner) = &source.runner {
        environment.insert(LINKED_REVISION.into(), runner.linked_revision.to_string());
    }
    environment
}

/// The update of the stopped sandbox to this source's start command and environment,
/// at the resource version OpenShell reported once it stopped.
pub(super) fn update_request(
    config: &FactoryConfiguration,
    deployment: DeploymentId,
    branch: &BranchName,
    source: &Source,
    resource_version: u64,
) -> p::UpdateSandboxRequest {
    p::UpdateSandboxRequest {
        workspace_scope: super::scope(&config.workspace),
        name: sandbox_name(deployment),
        command: Some(p::SandboxCommandUpdate {
            argv: source.command(branch),
        }),
        environment: Some(p::SandboxMapUpdate {
            values: environment(config, deployment, source),
        }),
        expected_resource_version: resource_version,
        ..Default::default()
    }
}

/// Whether the sandbox `name` runs this source's image, under its policy, with its shape
/// and its providers, as OpenShell recorded its create request: what a stop, an update of
/// its command and environment and a start keep. OpenShell records a created sandbox's
/// policy in its canonical form, which [`policy`] returns, so an unchanged policy compares
/// equal, and its size, driver configuration and providers as they were sent.
pub(super) fn runs(name: &str, sandbox: &p::Sandbox, source: &Source) -> bool {
    configured(name, sandbox, source)
        && sandbox
            .spec
            .as_ref()
            .and_then(|spec| spec.template.as_ref())
            .is_some_and(|template| template.image == source.image.as_str())
}

/// Whether the sandbox `name` runs this source beside its image: its policy, shape and
/// providers, and its start command. A runner whose own tree and tracked revision are the
/// ones it applied runs the image built from that same content, whatever digest a rebuild
/// of it names, and keeps serving while it runs the same command. A runner's command names
/// the own top-level entries its checkout includes, so a parent push that changes them
/// restarts the runner with its new command; one that adds or removes a link does not.
pub(super) fn runs_beside_image(
    name: &str,
    sandbox: &p::Sandbox,
    source: &Source,
    branch: &BranchName,
) -> bool {
    configured(name, sandbox, source)
        && sandbox
            .spec
            .as_ref()
            .is_some_and(|spec| spec.command == source.command(branch))
}

/// Whether the sandbox `name` runs under this source's policy, with its shape and its
/// providers.
fn configured(name: &str, sandbox: &p::Sandbox, source: &Source) -> bool {
    let mut attached = attached(name, source);
    attached.sort();
    sandbox.spec.as_ref().is_some_and(|spec| {
        let mut providers = spec.providers.clone();
        providers.sort();
        providers == attached
            && spec.template.as_ref().is_some_and(|template| {
                template.resources == source.shape.resources
                    && template.driver_config == source.shape.driver_config
            })
            && spec.policy.as_ref() == Some(&source.policy)
    })
}

/// Kubernetes resource limits, which OpenShell's Kubernetes driver applies to the
/// sandbox's workload container, as OpenShell makes them of a template's CPU and memory:
/// the quantities it names, or none.
fn limits(cpu: &str, memory: &str) -> Option<Struct> {
    let fields = [("cpu", cpu), ("memory", memory)]
        .into_iter()
        .filter(|(_, quantity)| !quantity.is_empty())
        .map(|(name, quantity)| {
            (
                name.to_owned(),
                Value {
                    kind: Some(Kind::StringValue(quantity.into())),
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    (!fields.is_empty()).then(|| Struct {
        fields: BTreeMap::from([(
            "limits".into(),
            Value {
                kind: Some(Kind::StructValue(Struct { fields })),
            },
        )]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_revision_requests_providers_by_label_once_in_the_files_form() {
        assert_eq!(requested_providers(None).unwrap(), Vec::<String>::new());
        assert_eq!(
            requested_providers(Some("{}")).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            requested_providers(Some("providers:\n  - vv-factory-model\n  - mail\n")).unwrap(),
            ["vv-factory-model", "mail"]
        );
        let many = format!(
            "providers: [{}]",
            (0..17)
                .map(|i| format!("p{i}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        for file in [
            "providers: [Model]",
            "providers: [-model]",
            "providers: [model, model]",
            "providers: model",
            "provider: [model]",
            many.as_str(),
        ] {
            assert!(requested_providers(Some(file)).is_err(), "{file}");
        }
    }

    #[test]
    fn sandbox_names_are_routable_dns_labels_from_the_deployment() {
        let deployment = DeploymentId::new();
        let name = sandbox_name(deployment);
        assert_eq!(name.len(), 17);
        assert!(deployment.to_string().ends_with(&name));
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        );
        assert!(!name.starts_with('-') && !name.contains("--"));
        assert_eq!(sandbox_name(deployment), name);
    }

    #[test]
    fn the_start_command_passes_repository_and_branch_as_arguments() {
        let repository = url::Url::parse("grpcs://lore.internal:41337/repository").unwrap();
        let branch = BranchName::parse("dev/jose/it's").unwrap();
        let command = start_command(&repository, &branch);
        assert_eq!(command[..2], ["/bin/sh", "-c"]);
        assert_eq!(
            command[2],
            "set -e\n\
             [ -d /sandbox/src/.lore ] || timeout -k 10 120 /opt/veoveo/lore/usr/local/bin/lore clone \"$1\" /sandbox/src --branch \"$2\"\n\
             cd /sandbox/src\n\
             timeout -k 10 120 /opt/veoveo/lore/usr/local/bin/lore sync --reset \"$2@$VEOVEO_REVISION\"\n\
             exec ./openshell/run"
        );
        assert_eq!(
            command[3..],
            [
                "factory",
                "grpcs://lore.internal:41337/repository",
                "dev/jose/it's"
            ]
        );
    }

    #[test]
    fn a_runners_start_command_includes_the_parents_own_entries_and_serves_the_tracked_branch() {
        let parent = url::Url::parse("grpcs://lore.internal:41337/parent").unwrap();
        let linked = url::Url::parse("grpcs://lore.internal:41337/linked").unwrap();
        let branch = BranchName::parse("main").unwrap();
        let entries = ["Cargo.toml", "openshell"].map(str::to_owned);
        let command = runner_start_command(
            &parent,
            &branch,
            &linked,
            "e726318bbc3fd75ac8733a7e030cc35b",
            &entries,
        );
        assert_eq!(command[..2], ["/bin/sh", "-c"]);
        assert_eq!(
            command[2],
            "set -e\n\
             parent=$1 branch=$2 linked=$3 tracked=$4\n\
             shift 4\n\
             view() { printf '/*\\n'; for entry in \"$@\"; do printf '!/%s\\n' \"$entry\"; done; }\n\
             if [ -d /sandbox/src/.lore ]; then\n\
             \x20 view \"$@\" > /sandbox/src/.lore/view\n\
             else\n\
             \x20 view \"$@\" > /sandbox/.view\n\
             \x20 timeout -k 10 120 /opt/veoveo/lore/usr/local/bin/lore clone \"$parent\" /sandbox/src --branch \"$branch\" --view /sandbox/.view\n\
             fi\n\
             [ -d /sandbox/link/.lore ] || timeout -k 10 120 /opt/veoveo/lore/usr/local/bin/lore clone \"$linked\" /sandbox/link --branch \"$tracked\"\n\
             cd /sandbox/link\n\
             timeout -k 10 120 /opt/veoveo/lore/usr/local/bin/lore sync --reset \"$tracked@$VEOVEO_LINKED_REVISION\"\n\
             cd /sandbox/src\n\
             timeout -k 10 120 /opt/veoveo/lore/usr/local/bin/lore sync --reset \"$branch@$VEOVEO_REVISION\"\n\
             export VEOVEO_TRACKED_BRANCH=\"$tracked\"\n\
             exec ./openshell/run"
        );
        assert_eq!(
            command[3..],
            [
                "runner",
                "grpcs://lore.internal:41337/parent",
                "main",
                "grpcs://lore.internal:41337/linked",
                "e726318bbc3fd75ac8733a7e030cc35b",
                "Cargo.toml",
                "openshell"
            ]
        );
    }

    #[test]
    fn the_factory_template_gives_size_and_driver_configuration_only() {
        let driver_config = Struct {
            fields: BTreeMap::from([(
                "kubernetes".into(),
                Value {
                    kind: Some(Kind::StructValue(Struct::default())),
                },
            )]),
        };
        let template = |workload: p::SandboxWorkloadConfig| p::SandboxWorkloadTemplate {
            spec: Some(p::SandboxWorkloadTemplateSpec {
                workload: Some(workload),
                driver_config: Some(driver_config.clone()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let sized = |cpu: &str, memory: &str| p::SandboxWorkloadConfig {
            resources: Some(p::SandboxResources {
                cpu: cpu.into(),
                memory: memory.into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let shape = Shape::of(&template(sized("4", "8Gi")), None).unwrap();
        assert_eq!(shape.resources, limits("4", "8Gi"));
        assert_eq!(shape.driver_config.as_ref(), Some(&driver_config));
        assert!(Shape::of(&template(sized("4", "8Gi")), Some("16Gi")).is_err());
        assert!(Shape::of(&template(Default::default()), Some("16Gi")).is_err());
        let text = |value: &str| Value {
            kind: Some(Kind::StringValue(value.into())),
        };
        assert_eq!(
            limits("500m", ""),
            Some(Struct {
                fields: BTreeMap::from([(
                    "limits".into(),
                    Value {
                        kind: Some(Kind::StructValue(Struct {
                            fields: BTreeMap::from([("cpu".into(), text("500m"))]),
                        })),
                    },
                )]),
            })
        );
        assert_eq!(
            Shape::of(&template(Default::default()), None)
                .unwrap()
                .resources,
            None
        );
        for refused in [
            p::SandboxWorkloadConfig {
                image: "registry.internal:5000/factory-base@sha256:0".into(),
                ..sized("4", "8Gi")
            },
            p::SandboxWorkloadConfig {
                environment: HashMap::from([("A".into(), "b".into())]),
                ..sized("4", "8Gi")
            },
            p::SandboxWorkloadConfig {
                resources: Some(p::SandboxResources {
                    gpu: Some(Default::default()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ] {
            assert!(Shape::of(&template(refused), Some("16Gi")).is_err());
        }
        assert!(Shape::of(&p::SandboxWorkloadTemplate::default(), None).is_err());
    }

    #[test]
    fn a_repository_policy_only_adds_network_rules_of_its_own() {
        let base = openshell_policy::parse_sandbox_policy(
            "version: 1\nnetwork_policies:\n  internet:\n    endpoints:\n      - {host: \"**.*.*\", ports: [443]}\n    binaries:\n      - path: /**\n",
        )
        .unwrap();
        let added = policy(
            &base,
            Some("version: 1\nnetwork_policies:\n  packages:\n    endpoints:\n      - {host: packages.example, port: 443}\n    binaries:\n      - path: /**\n"),
        )
        .unwrap();
        let mut names = added.network_policies.keys().collect::<Vec<_>>();
        names.sort();
        assert_eq!(names, ["internet", "packages"]);
        // OpenShell records a created sandbox's policy canonicalized again, which leaves
        // it unchanged, so a push with the same policy compares equal.
        assert_eq!(
            openshell_policy::validate_and_canonicalize_sandbox_policy(added.clone()).unwrap(),
            added
        );
        assert!(
            policy(
                &base,
                Some("version: 1\nnetwork_policies:\n  internet:\n    endpoints:\n      - {host: packages.example, port: 443}\n    binaries:\n      - path: /**\n"),
            )
            .is_err()
        );
        assert!(
            policy(
                &base,
                Some("version: 1\nfilesystem_policy:\n  read_write: [/]\n")
            )
            .is_err()
        );
        assert_eq!(
            policy(&base, None).unwrap(),
            openshell_policy::validate_and_canonicalize_sandbox_policy(base.clone()).unwrap()
        );

        // A runner adds its parent's rules, then its linked repository's, each of its own;
        // a linked repository's rules name the parent's program.
        let rule = |name: &str, host: &str| {
            format!(
                "version: 1\nnetwork_policies:\n  {name}:\n    endpoints:\n      - {{host: {host}, port: 443}}\n    binaries:\n      - path: /sandbox/src/**\n"
            )
        };
        let parent = rule("packages", "packages.example");
        let linked = rule("team-api", "api.team.example");
        let runner = policies(
            &base,
            &[
                ("repository", Some(&parent)),
                ("linked repository", Some(&linked)),
            ],
        )
        .unwrap();
        let mut names = runner.network_policies.keys().collect::<Vec<_>>();
        names.sort();
        assert_eq!(names, ["internet", "packages", "team-api"]);
        let clash = policies(
            &base,
            &[
                ("repository", Some(&parent)),
                (
                    "linked repository",
                    Some(&rule("packages", "other.example")),
                ),
            ],
        )
        .unwrap_err()
        .to_string();
        assert!(
            clash.contains("the linked repository's openshell/policy.yaml redefines the repository's network policy `packages`"),
            "{clash}"
        );
    }

    #[test]
    fn a_linked_repository_names_no_program_under_its_checkout() {
        let rule = |binary: &str| {
            format!(
                "version: 1\nnetwork_policies:\n  team-api:\n    endpoints:\n      - {{host: api.example, port: 443}}\n    binaries:\n      - path: \"{binary}\"\n"
            )
        };
        // The parent's program, or a program of the image, may be named.
        for allowed in [
            "/usr/local/bin/node",
            "/sandbox/src/**",
            "/sandbox/src/target/release/server",
            "/usr/bin/curl",
            "/sandbox",
            "/sandbox/linked/**",
            "/sandbox/l?nk-other/x",
        ] {
            check_linked_policy(&rule(allowed))
                .unwrap_or_else(|error| panic!("{allowed}: {error:#}"));
        }
        // Anything that can match a path under /sandbox/link may not.
        for refused in [
            "/sandbox/link/run.sh",
            "/sandbox/link/**",
            "/sandbox/link",
            "/sandbox/**",
            "/**",
            "**",
            "/sandbox/*/run.sh",
            "/sandbox/l*/x",
            "/sandbox/l?nk/x",
            "/*/link/x",
            "/sandbox/{link,src}/x",
            "/sandbox/[kl]ink/x",
        ] {
            let error = check_linked_policy(&rule(refused)).unwrap_err().to_string();
            assert!(
                error.contains("which can lie under /sandbox/link")
                    && error.contains(
                        "its rules name programs of the image, such as /usr/local/bin/node, \
                         or the parent's under /sandbox/src, and nothing that could match \
                         /sandbox/link"
                    ),
                "{refused}: {error}"
            );
        }
        // A runner's policies refuse it too, when its sandbox is composed.
        let base = openshell_policy::parse_sandbox_policy("version: 1\n").unwrap();
        assert!(policies(&base, &[("linked repository", Some(&rule("/**")))]).is_err());
        assert!(policies(&base, &[("repository", Some(&rule("/**")))]).is_ok());
    }
}
