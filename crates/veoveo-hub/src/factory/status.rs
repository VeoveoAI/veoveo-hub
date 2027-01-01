//! Why an instance serves or does not: OpenShell's view of its sandbox, and what the
//! Hub last applied to it and why that failed.
use chrono::Utc;
use openshell_sdk::raw::proto as p;
use serde::Serialize;
use veoveo_types::DeploymentId;

use super::Revision;
use crate::{HubServerHealth, HubServerHealthState};

/// An instance's status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceStatus {
    pub deployment: DeploymentId,
    /// The OpenShell workspace of the instance's sandbox.
    pub workspace: String,
    /// The name of the instance's sandbox, which its output in the log store carries.
    pub sandbox_name: String,
    /// OpenShell's ID of the sandbox while it exists. Its workload and supervisor pods
    /// both carry it as `openshell.ai/boundary-pair`, so one log query by that label
    /// returns the server's output and OpenShell's network denials for it.
    pub sandbox_id: Option<String>,
    /// Absent when OpenShell confirms the sandbox is missing. Its phase is
    /// unknown when a launch or registration supersedes the observation.
    pub sandbox: Option<SandboxStatus>,
    /// The revision the Hub last applied to the sandbox.
    pub applied_revision: Option<Revision>,
    /// The applied revision while it serves: the sandbox is ready and its server
    /// registered or resumed after the Hub last restarted or created it.
    pub serving_revision: Option<Revision>,
    /// Why the Hub's last step for the instance failed, until a later one succeeds.
    pub failed: Option<Failure>,
    /// Why the instance was created above a cap.
    pub warning: Option<String>,
    /// The providers its revision requested in `openshell/providers.yaml` that the
    /// installation does not grant its repository, so the sandbox runs without them. A
    /// runner's are those of its linked repository's tracked branch.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ungranted_providers: Vec<String>,
    /// For a runner, its link, the linked repository and the branch of it the link
    /// tracks, where people push to change what the runner serves, and the revision of
    /// that branch the Hub last applied. `appliedRevision` is the branch's own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner: Option<RunnerStatus>,
}

/// What a runner serves beside its branch's program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerStatus {
    pub link: veoveo_hub_sdk::hub::LinkName,
    pub linked_repository: String,
    pub tracked_branch: super::TrackedBranch,
    pub linked_revision: Option<Revision>,
    /// Confirmed alongside the serving program, never inferred from an applied pin alone.
    pub serving_linked_revision: Option<Revision>,
}

/// The sandbox's lifecycle as OpenShell reports it. OpenShell restarts its main program
/// whenever it exits, with backoff, so a failed fetch, build or server start shows as
/// its exit code and restart count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxStatus {
    pub phase: Phase,
    /// The main program's last exit code; signals count as 128 plus the signal number.
    /// OpenShell clears it once a restarted program becomes ready.
    pub exit_code: Option<i32>,
    /// Consecutive restarts in the current crash loop; a stop resets it.
    pub restart_count: u32,
    /// OpenShell's readiness and lifecycle conditions, such as a scheduling failure.
    pub conditions: Vec<Condition>,
}

/// OpenShell's lifecycle phase of a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Provisioning,
    Starting,
    Ready,
    Stopping,
    Stopped,
    Completed,
    Error,
    Deleting,
    Unknown,
}

/// One OpenShell condition: its type, status, reason and message, as OpenShell or the
/// compute platform reported them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    #[serde(rename = "type")]
    pub kind: String,
    pub status: String,
    pub reason: String,
    pub message: String,
}

/// The Hub's step that failed, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Failure {
    pub stage: Stage,
    pub message: String,
}

/// The Hub's steps for an instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Creating or migrating the database of the instance's data environment.
    Database,
    /// Building the pushed revision's environment image.
    Build,
    /// Creating the instance would exceed an enforced cap.
    Capacity,
    /// Creating the instance's provider or sandbox.
    Create,
    /// Setting the sandbox's policy, stopping and starting it.
    Restart,
    /// Deleting the sandbox, its providers and the instance.
    Delete,
}

impl Stage {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::Build => "build",
            Self::Capacity => "capacity",
            Self::Create => "create",
            Self::Restart => "restart",
            Self::Delete => "delete",
        }
    }

    pub(super) fn parse(value: &str) -> anyhow::Result<Self> {
        Ok(match value {
            "database" => Self::Database,
            "build" => Self::Build,
            "capacity" => Self::Capacity,
            "create" => Self::Create,
            "restart" => Self::Restart,
            "delete" => Self::Delete,
            other => anyhow::bail!("unknown factory stage `{other}`"),
        })
    }
}

impl Phase {
    pub(super) fn of(sandbox: &p::Sandbox) -> Self {
        let phase = sandbox.status.as_ref().map_or(0, |status| status.phase);
        match p::SandboxPhase::try_from(phase).unwrap_or(p::SandboxPhase::Unknown) {
            p::SandboxPhase::Provisioning => Self::Provisioning,
            p::SandboxPhase::Starting => Self::Starting,
            p::SandboxPhase::Ready => Self::Ready,
            // The Hub never suspends a factory sandbox; an operator's suspend reads as a stop,
            // so the status vocabulary console reads stays the same.
            p::SandboxPhase::Stopping | p::SandboxPhase::Suspending => Self::Stopping,
            p::SandboxPhase::Stopped | p::SandboxPhase::Suspended => Self::Stopped,
            p::SandboxPhase::Completed => Self::Completed,
            p::SandboxPhase::Error => Self::Error,
            p::SandboxPhase::Deleting => Self::Deleting,
            p::SandboxPhase::Unknown | p::SandboxPhase::Unspecified => Self::Unknown,
        }
    }
}

impl SandboxStatus {
    pub(super) fn unknown() -> Self {
        Self {
            phase: Phase::Unknown,
            exit_code: None,
            restart_count: 0,
            conditions: Vec::new(),
        }
    }

    pub(crate) fn of(sandbox: &p::Sandbox) -> Self {
        let status = sandbox.status.as_ref();
        Self {
            phase: Phase::of(sandbox),
            exit_code: status.and_then(|status| status.exit_code),
            restart_count: status.map_or(0, |status| status.restart_count),
            conditions: status
                .map(|status| {
                    status
                        .conditions
                        .iter()
                        .map(|condition| Condition {
                            kind: condition.r#type.clone(),
                            status: condition.status.clone(),
                            reason: condition.reason.clone(),
                            message: condition.message.clone(),
                        })
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    /// Why the sandbox is not ready, as its unmet conditions say, such as
    /// `PodScheduled: Unschedulable: 0/1 nodes are available: 1 Insufficient cpu.`, or
    /// none when no condition is unmet. A sandbox that is not suspended is as it should be.
    pub fn unmet(&self) -> Option<String> {
        let unmet = self
            .conditions
            .iter()
            .filter(|condition| condition.status != "True" && condition.kind != "Suspended")
            .map(|condition| {
                [&condition.kind, &condition.reason, &condition.message]
                    .into_iter()
                    .filter(|part| !part.is_empty())
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(": ")
            })
            .collect::<Vec<_>>();
        (!unmet.is_empty()).then(|| unmet.join("; "))
    }
}

impl InstanceStatus {
    /// Whether a wait for the instance is over: its applied revision serves, the Hub's
    /// last step for it failed, or its sandbox's program exited since its last start,
    /// which OpenShell reports as an error or as a restart.
    pub fn settled(&self) -> bool {
        let serves = self.applied_revision.is_some()
            && self.serving_revision == self.applied_revision
            && self
                .runner
                .as_ref()
                .is_none_or(|runner| runner.serving_linked_revision.is_some());
        let exited = self
            .sandbox
            .as_ref()
            .is_some_and(|sandbox| sandbox.phase == Phase::Error || sandbox.restart_count > 0);
        serves || exited || self.failed.is_some()
    }

    /// The instance's health in the Hub's catalog: healthy while its sandbox is ready
    /// and the Hub's last step for it succeeded, degraded while the sandbox is on its
    /// way to ready, awaiting confirmation or still serves after a failed step,
    /// offline otherwise.
    pub fn health(&self) -> HubServerHealth {
        let phase = self.sandbox.as_ref().map(|sandbox| sandbox.phase);
        let state = match (phase, &self.failed) {
            (Some(Phase::Ready), None) if self.serving_revision.is_some() => {
                HubServerHealthState::Healthy
            }
            (
                Some(
                    Phase::Ready
                    | Phase::Provisioning
                    | Phase::Starting
                    | Phase::Stopping
                    | Phase::Unknown,
                ),
                _,
            ) => HubServerHealthState::Degraded,
            _ => HubServerHealthState::Offline,
        };
        HubServerHealth {
            state,
            checked_at: Utc::now(),
        }
    }
}
