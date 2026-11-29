//! Capture one authenticated request's routing. Headers never carry authority.
use std::collections::BTreeMap;

use veoveo_hub_sdk::{ResolvedComponent, ResolvedComposition, ServerSlug};
use veoveo_types::PrincipalId;

use super::BranchName;
use crate::{AuthenticatedSubject, HubCatalog, HubState, registration::RegistrationSnapshot};

mod kernel;

#[derive(Debug, thiserror::Error)]
pub enum ExecutionAdmissionError {
    #[error("captured execution composition is unavailable")]
    MissingCapture,
    #[error("execution composition storage is unavailable: {0}")]
    Storage(#[from] anyhow::Error),
}

/// Why a request's selection routes no instance of a server.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unavailable {
    #[error("the selected branch `{0}` has no registered instance")]
    Selected(BranchName),
    #[error("the base branch `{0}` has no registered instance")]
    Base(BranchName),
    #[error("several instances of branch `{0}` are registered")]
    Ambiguous(BranchName),
    #[error("the installation names no base branch")]
    NoBaseBranch,
}

/// One request's admitted routing: the captured composition, and why it routes no
/// instance of a server that has instances or that the principal's selection names.
/// A captured composition carries no causes; its routing never changes.
#[derive(Debug, Clone)]
pub struct Admitted {
    pub composition: ResolvedComposition,
    pub unavailable: BTreeMap<ServerSlug, Unavailable>,
}

/// The request's routing: the composition it already captured, as a delegated call or
/// a retained Task carries it, or else a new one from the current registrations and
/// the principal's selection, which is retained before it routes anything.
pub async fn admit_execution(
    state: &HubState,
    catalog: &HubCatalog,
    subject: &mut AuthenticatedSubject,
) -> Result<Admitted, ExecutionAdmissionError> {
    let admitted = if let Some(captured) = &subject.execution {
        let composition = state
            .hub_store()
            .composition(&captured.composition)
            .await?
            .filter(|composition| composition.context() == *captured)
            .ok_or(ExecutionAdmissionError::MissingCapture)?;
        Admitted {
            composition,
            unavailable: BTreeMap::new(),
        }
    } else {
        let base = catalog
            .control_plane()
            .execution
            .as_ref()
            .and_then(|execution| execution.base_branch.as_ref());
        let selection = state.hub_store().selection(&subject.principal.id).await?;
        let admitted = route(catalog.registrations(), base, &selection);
        state
            .hub_store()
            .retain_composition(&admitted.composition)
            .await?;
        admitted
    };
    subject.execution = Some(admitted.composition.context());
    Ok(admitted)
}

/// The registrations `person`'s selection routes to now, as their tools reach them, or the base
/// branch's for no person: for a read that keeps no composition.
pub async fn routed_for(
    state: &HubState,
    catalog: &HubCatalog,
    person: Option<&PrincipalId>,
) -> Result<RegistrationSnapshot, ExecutionAdmissionError> {
    let composition = routed_composition(state, catalog, person).await?;
    Ok(catalog.registrations().selected(&composition))
}

/// The composition `person`'s selection routes to now, or the base branch's for no person,
/// kept nowhere: for checking that a connection still reaches the instance it opened on.
pub async fn routed_composition(
    state: &HubState,
    catalog: &HubCatalog,
    person: Option<&PrincipalId>,
) -> Result<ResolvedComposition, ExecutionAdmissionError> {
    let base = catalog
        .control_plane()
        .execution
        .as_ref()
        .and_then(|execution| execution.base_branch.as_ref());
    let selection = match person {
        Some(person) => state.hub_store().selection(person).await?,
        None => BTreeMap::new(),
    };
    Ok(route(catalog.registrations(), base, &selection).composition)
}

/// What a person's selection routes to now, for a read that keeps no composition.
#[derive(Debug, Clone)]
pub struct PersonRoutes {
    pub base: Option<BranchName>,
    pub selection: BTreeMap<ServerSlug, BranchName>,
    pub unavailable: BTreeMap<ServerSlug, Unavailable>,
}

/// [`PersonRoutes`] of `person`, by the routing their calls take.
pub async fn routes_for(
    state: &HubState,
    catalog: &HubCatalog,
    person: &PrincipalId,
) -> Result<PersonRoutes, ExecutionAdmissionError> {
    let base = catalog
        .control_plane()
        .execution
        .as_ref()
        .and_then(|execution| execution.base_branch.as_ref());
    let selection = state.hub_store().selection(person).await?;
    let admitted = route(catalog.registrations(), base, &selection);
    Ok(PersonRoutes {
        base: base.cloned(),
        selection,
        unavailable: admitted.unavailable,
    })
}

/// Route each server to its newest registered deployment that is not an instance, then
/// [`select_instances`] over it.
pub(super) fn route(
    registrations: &RegistrationSnapshot,
    base: Option<&BranchName>,
    selection: &BTreeMap<ServerSlug, BranchName>,
) -> Admitted {
    let routed = registrations
        .namespaces()
        .iter()
        .map(|(server, namespace)| {
            (
                server.clone(),
                ResolvedComponent::Deployment {
                    deployment: namespace.routed,
                },
            )
        })
        .collect();
    select_instances(routed, registrations, base, selection)
}

/// Route each server that has registered instances, or that `selection` names, to the
/// instance of its selected branch, or else of the base branch, and a server whose branch
/// is linked to that branch's runners, one per link. A server without that instance is
/// unavailable, never served by another branch or by a deployment that is not an
/// instance; so is a branch with both an instance and runners, as one with two
/// instances is. Other servers keep their deployment in `routed`.
pub(super) fn select_instances(
    routed: BTreeMap<ServerSlug, ResolvedComponent>,
    registrations: &RegistrationSnapshot,
    base: Option<&BranchName>,
    selection: &BTreeMap<ServerSlug, BranchName>,
) -> Admitted {
    // Each candidate is a component one branch of a server may route to: one per
    // instance, and one for all the runners of a branch.
    let mut candidates = Vec::<ResolvedComponent>::new();
    let mut instances = BTreeMap::<&ServerSlug, Vec<_>>::new();
    let mut runners = BTreeMap::<(&ServerSlug, &BranchName), usize>::new();
    for server in registrations.iter() {
        let Some(branch) = &server.branch else {
            continue;
        };
        let served = instances.entry(&server.slug).or_default();
        match server.link() {
            None => {
                served.push((branch, candidates.len()));
                candidates.push(ResolvedComponent::Deployment {
                    deployment: server.deployment,
                });
            }
            Some(link) => {
                let index = *runners.entry((&server.slug, branch)).or_insert_with(|| {
                    served.push((branch, candidates.len()));
                    candidates.push(ResolvedComponent::Runners {
                        runners: BTreeMap::new(),
                    });
                    candidates.len() - 1
                });
                if let ResolvedComponent::Runners { runners } = &mut candidates[index] {
                    runners.insert(link.clone(), server.deployment);
                }
            }
        }
    }
    for server in selection.keys() {
        instances.entry(server).or_default();
    }
    let mut components = routed;
    let mut unavailable = BTreeMap::new();
    for (server, served) in instances {
        let component = match instance(&served, selection.get(server), base) {
            Ok(candidate) => candidates[candidate].clone(),
            Err(cause) => {
                unavailable.insert(server.clone(), cause);
                ResolvedComponent::Unavailable {}
            }
        };
        components.insert(server.clone(), component);
    }
    Admitted {
        composition: ResolvedComposition::new(components),
        unavailable,
    }
}

/// The one candidate among `served` of the selected branch, or else of the base branch.
fn instance(
    served: &[(&BranchName, usize)],
    selected: Option<&BranchName>,
    base: Option<&BranchName>,
) -> Result<usize, Unavailable> {
    kernel::resolve(served, selected, base).map_err(|cause| match cause {
        kernel::Failure::SelectedMissing(branch) => Unavailable::Selected(branch.clone()),
        kernel::Failure::BaseMissing(branch) => Unavailable::Base(branch.clone()),
        kernel::Failure::NoBase => Unavailable::NoBaseBranch,
        kernel::Failure::Ambiguous(branch) => Unavailable::Ambiguous(branch.clone()),
    })
}
