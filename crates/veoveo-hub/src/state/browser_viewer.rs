//! Current admission of the installation's configured browser viewers.
use std::{collections::BTreeMap, time::Duration};

use anyhow::{Result, ensure};
use chrono::Utc;
use veoveo_audit_contract::InstallationAuditRole;
use veoveo_hub_sdk::{
    HubProfileId, PrincipalKind,
    apps::AppUri,
    registration::{Access, Risk, RouteAccess},
};
use veoveo_types::{InvocationProvenance, OAuthClientId};

use crate::{
    AuthenticatedSubject, HubCatalog, HubState, PolicyRequest,
    contract::HubAction,
    control_plane::{PolicyDecision, PolicyEffect, PolicyReasonCode, PolicyTarget, TraceId},
    registration::RegisteredServer,
};

const INSTANCE_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// An independently admitted operational browser view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BrowserViewer {
    Audit,
    Actors,
    Tasks,
    Usage,
    Overview,
}

/// The only App addresses trusted to carry these browser reads. Configuration
/// remains installation-owned and server-neutral.
#[derive(Debug, Clone, Default)]
pub struct BrowserViewers(BTreeMap<BrowserViewer, AppUri>);

impl BrowserViewers {
    pub fn new(entries: impl IntoIterator<Item = (BrowserViewer, Option<AppUri>)>) -> Result<Self> {
        let mut apps = BTreeMap::new();
        for (viewer, uri) in entries {
            let Some(uri) = uri else { continue };
            ensure!(
                !apps.values().any(|existing| existing == &uri),
                "each browser viewer must bind a distinct App address"
            );
            ensure!(
                apps.insert(viewer, uri).is_none(),
                "browser viewer is configured twice"
            );
        }
        Ok(Self(apps))
    }
}

impl HubState {
    pub fn with_browser_viewers(mut self, viewers: BrowserViewers) -> Self {
        self.browser_viewers = viewers;
        self
    }

    /// Sign provenance only after the browser bridge admitted the App's linked tool.
    pub(crate) async fn browser_viewer_for_tool(
        &self,
        catalog: &HubCatalog,
        profile: &HubProfileId,
        source: &AuthenticatedSubject,
        app: &str,
        server: &RegisteredServer,
    ) -> Result<Option<AppUri>> {
        let Some((kind, viewer)) = self
            .browser_viewers
            .0
            .iter()
            .find(|(_, uri)| uri.as_str() == app)
        else {
            return Ok(None);
        };
        if source.delegation.is_some()
            || !browser_reader(catalog, profile, source, *kind)
            || !installed_viewer(catalog, viewer, server, &server.client_id)
        {
            return Ok(None);
        }
        Ok(self.not_factory(server).await?.then(|| viewer.clone()))
    }

    /// Recheck the permission and exact deployment on every admitted viewer read.
    pub async fn admits_browser_viewer(
        &self,
        catalog: &HubCatalog,
        profile: &HubProfileId,
        subject: &AuthenticatedSubject,
        kind: BrowserViewer,
    ) -> Result<bool> {
        Ok(self
            .browser_viewer_decision(catalog, profile, subject, kind, false)
            .await?
            .is_some_and(|decision| decision.effect == PolicyEffect::Allow))
    }

    pub(crate) fn browser_viewer_target(&self, kind: BrowserViewer) -> Option<PolicyTarget> {
        self.browser_viewers
            .0
            .get(&kind)
            .map(|uri| PolicyTarget::Resource {
                server: uri.server().clone(),
                uri: uri.resource_uri().clone(),
            })
    }

    /// Evaluate the registered resource, with additional risk and role checks for
    /// tenant reads. The general administrative action is never used here.
    pub(crate) async fn browser_viewer_decision(
        &self,
        catalog: &HubCatalog,
        profile: &HubProfileId,
        subject: &AuthenticatedSubject,
        kind: BrowserViewer,
        tenant: bool,
    ) -> Result<Option<PolicyDecision>> {
        let (Some(viewer), Some(exchange)) =
            (self.browser_viewers.0.get(&kind), &subject.delegation)
        else {
            return Ok(None);
        };
        let acting = &exchange.acting_server;
        if !browser_reader(catalog, profile, subject, kind)
            || exchange.task.is_some()
            || exchange.context.is_some()
            || exchange.expires_at <= Utc::now()
            || exchange.request_context.app.as_ref() != Some(viewer)
            || &acting.server != viewer.server()
        {
            return Ok(None);
        }
        let Some(server) = catalog.registrations().deployment(&acting.deployment) else {
            return Ok(None);
        };
        if !installed_viewer(catalog, viewer, server, &acting.client)
            || !self.not_factory(server).await?
        {
            return Ok(None);
        }
        let target = PolicyTarget::Resource {
            server: server.slug.clone(),
            uri: viewer.resource_uri().clone(),
        };
        let trace = TraceId::parse(&subject.audit.trace_id)?;
        let selected = catalog.with_registrations(
            catalog
                .registrations()
                .narrowed(&server.slug, server.deployment),
        );
        let mut decision = selected.decide(PolicyRequest {
            principal: &subject.principal,
            profile,
            action: HubAction::ResourcesRead.into(),
            target: &target,
            trace_id: &trace,
        });
        let denial = if decision.effect != PolicyEffect::Allow {
            Some(decision.reason)
        } else if !self
            .oauth_action_admitted(&selected, subject, HubAction::ResourcesRead, &target)
            .await?
        {
            Some(PolicyReasonCode::PolicyDeny)
        } else if tenant {
            if kind == BrowserViewer::Audit
                || !subject
                    .actor
                    .roles
                    .contains(InstallationAuditRole::Administrator.id())
            {
                Some(PolicyReasonCode::MissingRole)
            } else {
                let needed = server
                    .authorization
                    .requirements
                    .resources
                    .get(viewer.resource_uri());
                let permitted = match needed {
                    Some(RouteAccess::Permission(name)) => server
                        .authorization
                        .permissions
                        .iter()
                        .find(|permission| &permission.permission == name)
                        .is_some_and(|permission| {
                            permission.access == Access::Read
                                && crate::policy::grants_with_risks(
                                    &catalog.control_plane().authorization,
                                    &subject.principal,
                                    permission,
                                    &[Risk::Sensitive, Risk::Administer],
                                )
                        }),
                    _ => false,
                };
                (!permitted).then_some(PolicyReasonCode::MissingPermission)
            }
        } else {
            None
        };
        if let Some(reason) = denial {
            decision.effect = PolicyEffect::Deny;
            decision.reason = reason;
            decision.granted.clear();
        } else if tenant {
            decision
                .granted
                .retain(|permission| decision.permission.as_ref() == Some(permission));
        }
        Ok(Some(decision))
    }

    async fn not_factory(&self, server: &RegisteredServer) -> Result<bool> {
        Ok(!tokio::time::timeout(
            INSTANCE_READ_TIMEOUT,
            crate::factory::is_instance(self.platform_store(), server.deployment),
        )
        .await??)
    }
}

fn browser_reader(
    catalog: &HubCatalog,
    profile: &HubProfileId,
    subject: &AuthenticatedSubject,
    kind: BrowserViewer,
) -> bool {
    let Some(browser) = &catalog.control_plane().computers else {
        return false;
    };
    &browser.profile == profile
        && browser.oauth_client == subject.access_token.oauth_client_id
        && subject.access_token.session_family.is_some()
        && subject.actor.kind == PrincipalKind::User
        && matches!(
            &subject.authority.provenance,
            InvocationProvenance::Direct { initiator } if initiator == &subject.actor.id
        )
        && (kind != BrowserViewer::Audit
            || [
                InstallationAuditRole::Administrator,
                InstallationAuditRole::Auditor,
            ]
            .into_iter()
            .any(|role| subject.actor.roles.contains(role.id())))
}

fn installed_viewer(
    catalog: &HubCatalog,
    viewer: &AppUri,
    server: &RegisteredServer,
    client: &OAuthClientId,
) -> bool {
    &server.slug == viewer.server()
        && &server.client_id == client
        && catalog.registrations().deployment(&server.deployment) == Some(server)
        && !server.orphaned
        && server.branch.is_none()
        && server.runner.is_none()
        && catalog
            .registrations()
            .namespaces()
            .get(&server.slug)
            .is_some_and(|namespace| namespace.routed == server.deployment)
        && catalog
            .control_plane()
            .native_upstreams
            .as_ref()
            .is_some_and(|native| {
                native
                    .bindings
                    .iter()
                    .any(|entry| entry.endpoint == server.endpoint)
            })
        && server
            .authorization
            .requirements
            .resources
            .get(viewer.resource_uri())
            .is_some_and(|access| access.permission().is_some())
}

#[cfg(test)]
mod tests {
    use veoveo_hub_sdk::registration::RouteAccess;
    use veoveo_types::{DeploymentId, PermissionName};

    use super::*;
    use crate::{
        control_plane::{HubControlPlane, NativeUpstreamBinding, NativeUpstreams},
        registration::RegistrationSnapshot,
    };

    #[test]
    fn audit_viewer_belongs_to_the_current_installed_deployment() {
        let app = AppUri::parse("ui://fixture/audit").unwrap();
        let mut server = crate::test_catalog::registered_server(
            "fixture",
            "http://fixture.internal:8800/fixture/mcp",
        );
        std::sync::Arc::make_mut(&mut server.authorization)
            .requirements
            .resources
            .insert(
                app.resource_uri().clone(),
                RouteAccess::Permission(PermissionName::parse("fixture.audit.read").unwrap()),
            );
        let mut plane: HubControlPlane = serde_json::from_value(serde_json::json!({
            "identityProviders": [], "authorizationServers": [], "profiles": [],
            "tenants": [], "policies": [], "dataLabels": [], "oidcClients": []
        }))
        .unwrap();
        plane.native_upstreams = Some(NativeUpstreams {
            gateway: url::Url::parse("https://gateway.example:8443").unwrap(),
            certificate_authority: "/trusted/gateway-ca.pem".into(),
            bearer_environment: "GATEWAY_REFERENCE".into(),
            bindings: vec![NativeUpstreamBinding {
                endpoint: server.endpoint.clone(),
                workspace: "services".into(),
                sandbox: "fixture".into(),
                port: 8800,
            }],
        });
        let base = HubCatalog::from_control_plane(plane, crate::test_catalog::binding()).unwrap();
        let live = base.with_registrations(RegistrationSnapshot::new([server.clone()]));
        assert!(installed_viewer(&live, &app, &server, &server.client_id));
        assert!(!installed_viewer(
            &live,
            &AppUri::parse("ui://fixture/unapproved").unwrap(),
            &server,
            &server.client_id
        ));
        assert!(!installed_viewer(
            &live,
            &app,
            &server,
            &OAuthClientId::parse("other-client").unwrap()
        ));
        let mut branch = server.clone();
        branch.branch = Some("main".parse().unwrap());
        let branched = base.with_registrations(RegistrationSnapshot::new([branch.clone()]));
        assert!(!installed_viewer(
            &branched,
            &app,
            &branch,
            &branch.client_id
        ));
        let mut next = server.clone();
        next.deployment = DeploymentId::new();
        next.registered_at += chrono::TimeDelta::seconds(1);
        let live =
            base.with_registrations(RegistrationSnapshot::new([server.clone(), next.clone()]));
        assert!(!installed_viewer(&live, &app, &server, &server.client_id));
        assert!(installed_viewer(&live, &app, &next, &next.client_id));
    }
}
