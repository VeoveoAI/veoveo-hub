//! Join the selected registrations to serving Factory records. No sandbox RPC,
//! branch lookup or inventory of native repositories is needed on this path.
use super::{Revision, record};
use crate::registration::{RegisteredServer, RegistrationSnapshot};
use veoveo_store::PlatformStore;
use veoveo_types::DeploymentId;

pub struct ServingSource {
    pub deployment: DeploymentId,
    pub repository: String,
    pub branch: String,
    pub revision: Revision,
}

pub async fn serving_sources(
    store: &PlatformStore,
    selected: &RegistrationSnapshot,
) -> anyhow::Result<Vec<ServingSource>> {
    Ok(record::inventory(store)
        .await?
        .into_iter()
        .filter_map(|row| binding(selected.deployment(&row.deployment)?, row))
        .collect())
}

fn binding(server: &RegisteredServer, row: record::InventoryRow) -> Option<ServingSource> {
    if server.orphaned
        || server.served_at.is_none()
        || server.served_at != row.record.process.served_at
        || row.server.as_deref() != Some(server.slug.as_str())
        || row.branch != server.branch.as_ref()?.as_str()
    {
        return None;
    }
    let applied = row.record.revision?;
    let (repository, branch, revision) = match (&server.runner, row.record.runner) {
        (None, None) => (row.repository, row.branch, applied),
        (Some(route), Some(link))
            if route.link == link.link && route.repository.as_str() == link.linked_repository =>
        {
            (
                link.linked_repository,
                link.tracked_branch.name,
                link.linked_revision?,
            )
        }
        _ => return None,
    };
    Some(ServingSource {
        deployment: server.deployment,
        repository,
        branch,
        revision,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        execution::BranchName,
        factory::{RunnerStatus, TrackedBranch},
        registration::RunnerOf,
    };
    use veoveo_hub_sdk::{hub::LinkName, registration::RepositoryId};

    fn fixture() -> (RegisteredServer, record::InventoryRow) {
        let mut server =
            crate::test_catalog::registered_server("library", "https://library.test/mcp");
        let now = chrono::Utc::now();
        server.branch = Some(BranchName::parse("draft").unwrap());
        server.served_at = Some(now);
        let row = record::InventoryRow {
            deployment: server.deployment,
            server: Some(server.slug.to_string()),
            repository: "a".repeat(32),
            branch: "draft".into(),
            database: "test".into(),
            created_at: now,
            pusher: None,
            linked_pusher: None,
            record: record::Record {
                runner: None,
                revision: Some(Revision::parse("b".repeat(64)).unwrap()),
                process: record::Process {
                    launch_id: Some(uuid::Uuid::nil()),
                    served_at: Some(now),
                },
                failed: None,
                warning: None,
                ungranted_providers: vec![],
            },
        };
        (server, row)
    }

    #[test]
    fn only_the_selected_serving_generation_can_supply_content() {
        let (server, row) = fixture();
        let source = binding(&server, row).unwrap();
        assert_eq!(source.repository, "a".repeat(32));
        assert_eq!(source.revision.as_str(), "b".repeat(64));
        assert_eq!(source.branch, "draft");
        for change in 0..6 {
            let (mut server, mut row) = fixture();
            match change {
                0 => server.orphaned = true,
                1 => row.record.process.served_at = None,
                2 => row.record.revision = None,
                3 => row.branch = "other".into(),
                4 => {
                    row.record.process.served_at =
                        Some(chrono::Utc::now() + chrono::TimeDelta::seconds(1))
                }
                _ => row.server = None,
            }
            assert!(binding(&server, row).is_none());
        }
    }

    #[test]
    fn linked_content_uses_the_applied_link_even_if_the_parent_is_readable() {
        for complete in [false, true] {
            let (mut server, mut row) = fixture();
            let link = LinkName::parse("models").unwrap();
            server.runner = Some(RunnerOf {
                link: link.clone(),
                repository: RepositoryId::parse("c".repeat(32)).unwrap(),
            });
            row.record.runner = Some(RunnerStatus {
                link,
                linked_repository: "c".repeat(32),
                tracked_branch: TrackedBranch {
                    id: "d".repeat(32),
                    name: "experiment".into(),
                },
                serving_linked_revision: None,
                linked_revision: complete.then(|| Revision::parse("e".repeat(64)).unwrap()),
            });
            let source = binding(&server, row);
            if complete {
                let source = source.unwrap();
                assert_eq!(source.branch, "experiment");
                assert_eq!(source.repository, "c".repeat(32));
                assert_eq!(source.revision.as_str(), "e".repeat(64));
            } else {
                assert!(source.is_none());
            }
        }
    }
}
