//! Installation grants explain declared permissions. They confer no additional authority.
use super::ReadScope;
use crate::{HubCatalog, control_plane::GrantSubject, policy, registration::RegistrationSnapshot};
use serde::Serialize;
use std::collections::BTreeSet;
use veoveo_hub_sdk::{
    PrincipalKind,
    registration::{Access, Risk},
};
use veoveo_types::{GroupId, PermissionName, PrincipalId, RoleId, ServerSlug};

const ROLE_LIMIT: usize = 64;
const PERMISSION_LIMIT: usize = 512;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActorAccess {
    pub own: bool,
    pub roles: Vec<AssignedRole>,
    pub permissions: Option<Vec<ActorPermission>>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssignedRole {
    pub name: RoleId,
    pub source: RoleSource,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase", tag = "kind", content = "group")]
pub enum RoleSource {
    Direct,
    Group(GroupId),
    Tenant,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActorPermission {
    pub server: ServerSlug,
    pub name: PermissionName,
    pub access: Access,
    pub risks: BTreeSet<Risk>,
    pub denied: bool,
    pub granted_by: Vec<RoleId>,
}

impl ActorAccess {
    pub(super) fn summary(
        catalog: &HubCatalog,
        read: &ReadScope,
        id: &PrincipalId,
        kind: PrincipalKind,
    ) -> Self {
        let own = id == &read.actor.id && kind == read.actor.kind;
        let mut groups = if own {
            read.actor.groups.clone()
        } else {
            BTreeSet::new()
        };
        groups.extend(
            catalog
                .sections()
                .group_memberships(&read.tenant, id)
                .map(|m| m.group.clone()),
        );
        let mut grants = policy::matching_grants(
            &catalog.control_plane().authorization,
            id,
            kind,
            Some(&read.tenant),
            &groups,
        );
        let roles = grants
            .by_ref()
            .take(ROLE_LIMIT)
            .map(|g| AssignedRole {
                name: g.role.clone(),
                source: match &g.subject {
                    GrantSubject::Principal(_) => RoleSource::Direct,
                    GrantSubject::Group(group) => RoleSource::Group(group.clone()),
                    GrantSubject::TenantUsers {} => RoleSource::Tenant,
                },
            })
            .collect();
        Self {
            own,
            roles,
            permissions: None,
            truncated: grants.next().is_some(),
        }
    }

    pub(super) fn details(
        &mut self,
        catalog: &HubCatalog,
        read: &ReadScope,
        id: &PrincipalId,
        routed: &RegistrationSnapshot,
    ) {
        // Incomplete role coverage cannot establish that a permission is missing.
        if self.truncated {
            return;
        }
        let installation = &catalog.control_plane().authorization;
        let roles = installation
            .roles
            .iter()
            .filter(|role| self.roles.iter().any(|r| r.name == role.name))
            .collect::<Vec<_>>();
        let mut rows = Vec::new();
        let mut seen = BTreeSet::new();
        for server in routed.iter().filter(|s| !s.orphaned) {
            if let Some(runner) = &server.runner
                && catalog
                    .sections()
                    .repository_grant(&read.tenant, id, &runner.repository)
                    .is_none()
            {
                continue;
            }
            for declaration in &server.authorization.permissions {
                if !seen.insert((&server.slug, &declaration.permission)) {
                    continue;
                }
                if rows.len() == PERMISSION_LIMIT {
                    self.truncated = true;
                    break;
                }
                let risks = policy::effective_risks(installation, declaration);
                let granted_by = roles
                    .iter()
                    .filter(|r| {
                        risks.as_ref().is_some_and(|risks| {
                            r.allows(&declaration.permission, declaration.access, risks)
                        })
                    })
                    .map(|r| r.name.clone())
                    .collect();
                rows.push(ActorPermission {
                    server: server.slug.clone(),
                    name: declaration.permission.clone(),
                    access: declaration.access,
                    denied: risks.is_none(),
                    risks: risks.unwrap_or_else(|| declaration.risks.clone()),
                    granted_by,
                });
            }
            if self.truncated {
                break;
            }
        }
        rows.sort_by(|a, b| (&a.server, &a.name).cmp(&(&b.server, &b.name)));
        self.permissions = Some(rows);
    }
}
