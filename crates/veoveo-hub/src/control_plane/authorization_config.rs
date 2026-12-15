//! Installation-owned roles, grants, permission overrides and registration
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
}

/// Grants a matching permission when it allows the permission's access kind and every risk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallationRole {
    pub name: RoleId,
    pub access: BTreeSet<Access>,
    /// Exact permission names. Omission matches every name; an empty list matches none.
    #[serde(
        default,
        deserialize_with = "present_permissions",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "BTreeSet<PermissionName>")]
    pub permissions: Option<BTreeSet<PermissionName>>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub risks: BTreeSet<Risk>,
}

fn present_permissions<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<BTreeSet<PermissionName>>, D::Error> {
    BTreeSet::deserialize(deserializer).map(Some)
}

impl InstallationRole {
    pub fn allows(&self, name: &PermissionName, access: Access, risks: &BTreeSet<Risk>) -> bool {
        self.access.contains(&access)
            && risks.is_subset(&self.risks)
            && self
                .permissions
                .as_ref()
                .is_none_or(|names| names.contains(name))
    }
}

/// Gives one role to a principal or group, or to all users of a specified tenant.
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
    TenantUsers {},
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
    fn role_permissions_distinguish_omission_from_an_empty_list() {
        let unscoped = serde_json::json!({"name": "reader", "access": ["read"]});
        let empty = serde_json::json!({"name": "reader", "access": ["read"], "permissions": []});
        let scoped = serde_json::json!({
            "name": "reader", "access": ["read"], "permissions": ["fixture.records.read"]
        });
        for (wire, count) in [(unscoped, None), (empty, Some(0)), (scoped, Some(1))] {
            let role: InstallationRole = serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(role.permissions.as_ref().map(BTreeSet::len), count);
            assert_eq!(serde_json::to_value(role).unwrap(), wire);
        }
        for value in [
            serde_json::Value::Null,
            serde_json::json!(["*"]),
            serde_json::json!(["fixture"]),
            serde_json::json!(["fixture.*"]),
            serde_json::json!(["fixture."]),
        ] {
            assert!(
                serde_json::from_value::<InstallationRole>(serde_json::json!({
                    "name": "reader", "access": ["read"], "permissions": value
                }))
                .is_err()
            );
        }
    }

    #[test]
    fn tenant_users_is_a_typed_role_subject() {
        let wire = serde_json::json!({
            "role": "reader", "tenant": "dev", "subject": {"tenantUsers": {}}
        });
        let grant: RoleGrant = serde_json::from_value(wire.clone()).unwrap();
        assert!(matches!(&grant.subject, GrantSubject::TenantUsers {}));
        assert_eq!(serde_json::to_value(grant).unwrap(), wire);
        assert!(
            serde_json::from_value::<GrantSubject>(
                serde_json::json!({"tenantUsers": {"tenant": "dev"}})
            )
            .is_err()
        );
    }
}
