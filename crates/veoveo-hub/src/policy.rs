//! Authorization decisions over the Hub's catalog: installation roles and grants
//! over registered servers' declared permissions, policy rules and session freshness.
//! Authentication and durable freshness are callers' responsibilities.
mod catalog;
mod evaluation;
mod grants;
pub mod session;

pub use catalog::{PolicyCatalog, PolicyCatalogView};
pub use evaluation::{
    PolicyRequest, RuleMatchDetail, RuleOutcome, assemble_rule_outcome, decide, intersects,
    mcp_method_name, principal_rule_conditions, remember_strongest_missing_requirement,
    resource_scheme_from_uri, strongest_missing_rule_detail,
};
pub(crate) use grants::{effective_risks, grants_with_risks, matching_grants};
pub use grants::{granted_permissions, held_roles};

use crate::HubCatalog;
use crate::control_plane::{
    DataLabelDefinition, HubProfile, InstallationAuthorization, PolicyDecision, PolicySet,
    TenantDefinition,
};
pub(crate) use evaluation::{declared_route_access, resource_scheme_from_uri as resource_scheme};
use veoveo_hub_sdk::registration::AuthorizationDeclaration;
use veoveo_hub_sdk::{HubProfileId, ServerSlug};
use veoveo_types::{DataLabelId, PolicyVersion, TenantId};

impl PolicyCatalogView for HubCatalog {
    fn registry(&self) -> &crate::contract::CatalogRegistry {
        self.registry()
    }
    fn sections(&self) -> &crate::contract::AdmittedCatalogSections {
        self.sections()
    }
    fn profile(&self, id: &HubProfileId) -> Option<&HubProfile> {
        self.profile(id)
    }
    fn policy(&self, id: &PolicyVersion) -> Option<&PolicySet> {
        self.policy(id)
    }
    fn data_label(&self, id: &DataLabelId) -> Option<&DataLabelDefinition> {
        self.data_label(id)
    }
    fn tenant(&self, id: &TenantId) -> Option<&TenantDefinition> {
        self.tenant(id)
    }
    fn installation_authorization(&self) -> &InstallationAuthorization {
        &self.control_plane().authorization
    }
    /// The server's declaration. The runners of a linked server serve one program, so a
    /// view that holds several of them decides by their declaration while they all
    /// declare the same, and refuses while they differ.
    fn server_authorization(&self, server: &ServerSlug) -> Option<&AuthorizationDeclaration> {
        if let Some(server) = self.server(server) {
            return Some(server.authorization.as_ref());
        }
        let mut runners = self.registrations().runners(server);
        let first = runners.next()?;
        runners
            .all(|runner| runner.authorization == first.authorization)
            .then_some(first.authorization.as_ref())
    }
}
impl HubCatalog {
    pub fn decide(&self, request: PolicyRequest<'_>) -> PolicyDecision {
        let _timing = crate::request_observation::StageTimer::start(
            crate::request_observation::RequestStage::Policy,
        );
        decide(self, request)
    }
}
