//! Current admission of the installation's configured browser audit viewer.
use std::time::Duration;

use anyhow::Result;
use chrono::Utc;
use veoveo_audit_contract::InstallationAuditRole;
use veoveo_hub_sdk::{HubProfileId, PrincipalKind, apps::AppUri};
use veoveo_types::{InvocationProvenance, OAuthClientId};

use crate::{
    AuthenticatedSubject, HubCatalog, HubState, PolicyRequest,
    contract::HubAction,
    control_plane::{PolicyEffect, PolicyTarget, TraceId},
    registration::RegisteredServer,
};

const INSTANCE_READ_TIMEOUT: Duration = Duration::from_secs(5);

impl HubState {
    /// Bind the trusted installation's one exact browser Audit App, if configured.
    pub fn with_audit_viewer_app(mut self, app: Option<AppUri>) -> Self {
        self.audit_viewer_app = app;
        self
    }

    /// The provenance to sign after a browser call was admitted to the App's linked
    /// tool. The caller's selected deployment must still be the installed viewer.
    pub(crate) async fn audit_viewer_for_tool(
        &self,
        catalog: &HubCatalog,
        profile: &HubProfileId,
        source: &AuthenticatedSubject,
        app: &str,
        server: &RegisteredServer,
    ) -> Result<Option<AppUri>> {
        let Some(viewer) = &self.audit_viewer_app else {
            return Ok(None);
        };
        if source.delegation.is_some()
            || viewer.as_str() != app
            || !browser_reader(catalog, profile, source)
            || !installed_viewer(catalog, viewer, server, &server.client_id)
        {
            return Ok(None);
        }
        Ok(self.not_factory(server).await?.then(|| viewer.clone()))
    }

    /// Recheck the permission and deployment on every admitted audit viewer request.
    /// The calling route independently verifies session, revocation and partition.
    pub async fn admits_audit_viewer(
        &self,
        catalog: &HubCatalog,
        profile: &HubProfileId,
        subject: &AuthenticatedSubject,
    ) -> Result<bool> {
        let (Some(viewer), Some(exchange)) = (&self.audit_viewer_app, &subject.delegation) else {
            return Ok(false);
        };
        let acting = &exchange.acting_server;
        if !browser_reader(catalog, profile, subject)
            || exchange.task.is_some()
            || exchange.context.is_some()
            || exchange.expires_at <= Utc::now()
            || exchange.request_context.app.as_ref() != Some(viewer)
            || &acting.server != viewer.server()
        {
            return Ok(false);
        }
        let Some(server) = catalog.registrations().deployment(&acting.deployment) else {
            return Ok(false);
        };
        if !installed_viewer(catalog, viewer, server, &acting.client)
            || !self.not_factory(server).await?
        {
            return Ok(false);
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
        let decision = selected.decide(PolicyRequest {
            principal: &subject.principal,
            profile,
            action: HubAction::ResourcesRead.into(),
            target: &target,
            trace_id: &trace,
        });
        Ok(decision.effect == PolicyEffect::Allow
            && self
                .oauth_action_admitted(&selected, subject, HubAction::ResourcesRead, &target)
                .await?)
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
        && [
            InstallationAuditRole::Administrator,
            InstallationAuditRole::Auditor,
        ]
        .into_iter()
        .any(|role| subject.actor.roles.contains(role.id()))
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
