//! Installation-owned roles, grants, permission defaults and overrides, and registration
//! settings. Servers declare their permissions when they register.
use std::collections::BTreeSet;

use crate::contract::SecretReferenceId;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use veoveo_hub_sdk::registration::{Access, Risk};
use veoveo_types::{GroupId, PermissionName, PrincipalId, RoleId, TenantId};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallationAuthorization {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<InstallationRole>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<RoleGrant>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overrides: Vec<PermissionOverride>,
    /// Exact names of billed read permissions available by default to signed-in people.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub default_billed_read_permissions: BTreeSet<PermissionName>,
}

/// Grants a permission when it allows the permission's access kind and every risk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallationRole {
    pub name: RoleId,
    pub access: BTreeSet<Access>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub risks: BTreeSet<Risk>,
}

impl InstallationRole {
    pub fn allows(&self, access: Access, risks: &BTreeSet<Risk>) -> bool {
        self.access.contains(&access) && risks.is_subset(&self.risks)
    }
}

/// Gives one role to a group or principal, within one tenant or every tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleGrant {
    pub role: RoleId,
    pub subject: GrantSubject,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<TenantId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum GrantSubject {
    Group(GroupId),
    Principal(PrincipalId),
}

/// The escape hatch for a server that labels an action wrongly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    tag = "kind",
    deny_unknown_fields
)]
pub enum PermissionOverride {
    /// Treat the permission as carrying these additional risks.
    AddRisks {
        permission: PermissionName,
        risks: BTreeSet<Risk>,
    },
    /// Never grant the permission.
    Deny { permission: PermissionName },
}

impl PermissionOverride {
    pub fn permission(&self) -> &PermissionName {
        match self {
            Self::AddRisks { permission, .. } | Self::Deny { permission } => permission,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistrationSettings {
    /// A Hub-owned secret with the `registration_secret` purpose.
    pub secret: SecretReferenceId,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_documented_sections_decode() {
        let authorization: InstallationAuthorization = serde_json::from_value(serde_json::json!({
            "roles": [
                { "name": "member", "access": ["read", "write"] },
                { "name": "admin", "access": ["read", "write"], "risks": ["sensitive", "destructive", "billed", "physical", "administer"] }
            ],
            "grants": [
                { "role": "member", "subject": { "group": "tenant-members" } },
                { "role": "admin", "subject": { "group": "installation-admins" } }
            ],
            "overrides": [{ "kind": "deny", "permission": "time.admin" }]
        }))
        .unwrap();
        assert_eq!(authorization.roles.len(), 2);
        assert!(matches!(
            &authorization.grants[0].subject,
            GrantSubject::Group(group) if group.as_str() == "tenant-members"
        ));
        assert_eq!(
            authorization.overrides[0].permission().as_str(),
            "time.admin"
        );
        let registration: RegistrationSettings =
            serde_json::from_value(serde_json::json!({ "secret": "registration-secret" })).unwrap();
        assert_eq!(registration.secret.as_str(), "registration-secret");
        assert!(
            serde_json::from_value::<RegistrationSettings>(serde_json::json!({
                "secret": "registration-secret",
                "lease": { "renewEverySeconds": 10, "expiresAfterSeconds": 30 }
            }))
            .is_err(),
            "registrations have no lease"
        );
    }

    #[test]
    fn default_billed_reads_use_exact_names_and_omit_the_empty_set() {
        let absent: InstallationAuthorization =
            serde_json::from_value(serde_json::json!({})).unwrap();
        let empty: InstallationAuthorization =
            serde_json::from_value(serde_json::json!({"defaultBilledReadPermissions": []}))
                .unwrap();
        assert_eq!(absent, empty);
        assert_eq!(serde_json::to_value(empty).unwrap(), serde_json::json!({}));

        let configured =
            serde_json::json!({"defaultBilledReadPermissions": ["fixture.records.read"]});
        let authorization: InstallationAuthorization =
            serde_json::from_value(configured.clone()).unwrap();
        assert_eq!(serde_json::to_value(authorization).unwrap(), configured);
        for name in ["*", "fixture", "fixture.*", "fixture."] {
            assert!(
                serde_json::from_value::<InstallationAuthorization>(serde_json::json!({
                    "defaultBilledReadPermissions": [name]
                }))
                .is_err()
            );
        }
    }
}
