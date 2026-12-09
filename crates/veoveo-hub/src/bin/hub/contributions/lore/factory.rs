//! Factory sandboxes from Lore. A person turns a repository on with `watch`; the Hub
//! then subscribes to the repository's Lore notifications as that person. Each push of a
//! branch is prepared as its pusher: the Hub reads `openshell/` at the pushed revision and
//! applies it to the branch's instance, or removes the instance when the revision has no
//! `openshell/run`. A revision whose top level holds links is served by one runner per
//! link instead, each serving the branch of its linked repository that the link tracks,
//! which the Hub reads as the linked repository's watcher; a push to a tracked branch
//! applies to its runners as its pusher. Lore checks access only when a subscription starts and drops nothing
//! silently, ending a lagging stream instead, so on every subscription the Hub re-checks
//! every branch: it applies each latest revision it has not applied and removes the
//! instances of deleted branches. Hub acts in Lore only as a person, under that person's
//! current grant.
pub(crate) mod native;
pub(crate) mod read;
pub(crate) mod store;
pub(crate) mod watch;

use std::{future::Future, path::Path, pin::Pin};

use anyhow::Result;
use futures::stream::BoxStream;
use lore_proto::lore::notification::Event;
use veoveo_hub::factory::{LinkedPrepared, Prepared, Revision};
use veoveo_hub_sdk::hub::LinkName;
use veoveo_types::PrincipalId;

use super::{DeploymentId, RepositoryId};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A repository of a Lore deployment.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Watched {
    pub deployment: DeploymentId,
    pub repository: RepositoryId,
}

/// A branch of a repository as Lore reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Branch {
    pub id: super::BranchId,
    pub name: String,
    pub latest: Revision,
    /// Deleted or archived; Lore keeps the record of either.
    pub deleted: bool,
}

/// A link at the top level of a revision whose name is a lowercase DNS label, as the
/// revision's tree names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkNode {
    pub name: LinkName,
    /// The repository it links.
    pub repository: RepositoryId,
    /// The revision of the linked repository the link pins.
    pub pinned: Revision,
    /// Whether the link follows the parent's branch, Lore's default, rather than the branch
    /// of its pinned revision, as a link added with `--disable-branching` does.
    pub follows: bool,
}

/// A branch revision's links and its own tree without them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParentTree {
    pub links: Vec<LinkNode>,
    pub own: veoveo_hub::factory::OwnTree,
}

/// Lore refused the person, or the Hub issues the person no Lore token for the
/// repository.
#[derive(Debug, thiserror::Error)]
#[error("{detail}")]
pub(crate) struct Refused {
    pub detail: String,
    pub by: Refuser,
}

/// Which side refused the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refuser {
    /// The Hub issues the person no Lore token: they hold no grant on the repository.
    Hub,
    /// Lore refused the person's token. Lore answers so to any token it cannot verify,
    /// as when it cannot reach the Hub's keys, so this alone does not say the person
    /// lost access.
    Lore,
}

impl Refused {
    /// The Hub issues the person no Lore token.
    pub fn by_hub(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            by: Refuser::Hub,
        }
    }

    /// Lore refused the person's token.
    pub fn by_lore(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            by: Refuser::Lore,
        }
    }
}

/// Lore's answer to a call that failed, other than a refusal of the person.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub(crate) struct Answered {
    pub code: tonic::Code,
    pub message: String,
}

/// A repository's notifications, as one subscription receives them.
pub(crate) type Events = BoxStream<'static, Result<Event, tonic::Status>>;

/// What the Hub does in Lore, each time as `person` under their current grant.
pub(crate) trait Lore: Send + Sync + 'static {
    /// The repository of `id` that the deployment registers for the tenant.
    fn locate(&self, id: &RepositoryId, tenant: &veoveo_types::TenantId) -> Option<Watched>;
    /// Subscribe to the repository's notifications; the stream is open once this
    /// returns.
    fn subscribe<'a>(
        &'a self,
        person: &'a PrincipalId,
        watched: &'a Watched,
    ) -> BoxFuture<'a, Result<Events>>;
    /// Every branch of the repository, deleted ones included.
    fn branches<'a>(
        &'a self,
        person: &'a PrincipalId,
        watched: &'a Watched,
    ) -> BoxFuture<'a, Result<Vec<Branch>>>;
    fn branch<'a>(
        &'a self,
        person: &'a PrincipalId,
        watched: &'a Watched,
        id: &'a super::BranchId,
    ) -> BoxFuture<'a, Result<Branch>>;
    /// Who committed the revision.
    fn committer<'a>(
        &'a self,
        person: &'a PrincipalId,
        watched: &'a Watched,
        revision: &'a Revision,
    ) -> BoxFuture<'a, Result<PrincipalId>>;
    /// Read `openshell/` at the revision into `directory`; none when the revision has no
    /// executable `openshell/run`.
    fn read<'a>(
        &'a self,
        person: &'a PrincipalId,
        watched: &'a Watched,
        revision: &'a Revision,
        directory: &'a Path,
    ) -> BoxFuture<'a, Result<Option<Prepared>>>;
    /// Whether the revision has an executable `openshell/run`, from its tree alone.
    fn asks_to_serve<'a>(
        &'a self,
        person: &'a PrincipalId,
        watched: &'a Watched,
        revision: &'a Revision,
    ) -> BoxFuture<'a, Result<bool>>;
    /// The links at the top level of the revision and its own tree without them, read
    /// without entering the links; a revision that holds a link the factory's checkout
    /// cannot leave out, below its top level or not named by a lowercase DNS label, is
    /// refused, as is one whose own top-level entry a runner's view cannot include.
    fn links<'a>(
        &'a self,
        person: &'a PrincipalId,
        watched: &'a Watched,
        revision: &'a Revision,
    ) -> BoxFuture<'a, Result<ParentTree>>;
    /// The branch the revision lives on.
    fn revision_branch<'a>(
        &'a self,
        person: &'a PrincipalId,
        watched: &'a Watched,
        revision: &'a Revision,
    ) -> BoxFuture<'a, Result<super::BranchId>>;
    /// Read the `openshell/policy.yaml` and `openshell/providers.yaml` a linked
    /// repository's revision holds, into `directory`.
    fn read_linked<'a>(
        &'a self,
        person: &'a PrincipalId,
        watched: &'a Watched,
        revision: &'a Revision,
        directory: &'a Path,
    ) -> BoxFuture<'a, Result<LinkedPrepared>>;
}

#[cfg(test)]
mod tests;
