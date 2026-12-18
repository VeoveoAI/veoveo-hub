use super::auth_support::internal_error_response;
use crate::audit::{
    AdminAdmission, AdminCompletion, AdminOperationFailure, AdministrativeAccess,
    AdministrativeOperation,
};
use crate::contract::{ActionAccess, HubAction, PolicyAction};
use crate::control_plane::{HubProfile, PolicyDecision, PolicyEffect, PolicyTarget, TraceId};
use crate::{AuthenticatedSubject, HubCatalog, HubState, PolicyRequest};
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use std::{sync::Arc, time::Instant};
use veoveo_audit_contract::{AuditOutcome, AuditTarget};
use veoveo_hub_sdk::HubProfileId;
pub struct AdminAuthorizationRequest {
    pub audit_target: Option<AuditTarget>,
    pub action: PolicyAction,
    pub target: PolicyTarget,
    pub operation: AdministrativeOperation,
    pub started_at: Instant,
}

pub async fn authorize_hub_action(
    hub: &HubState,
    catalog: Arc<HubCatalog>,
    profile_id: &HubProfileId,
    subject: AuthenticatedSubject,
    request: AdminAuthorizationRequest,
) -> std::result::Result<(Arc<HubCatalog>, HubProfile, AuthenticatedSubject), Box<Response>> {
    authorize(hub, catalog, profile_id, subject, request, false).await
}

/// [`authorize_hub_action`] for reading the tenant's factory inventory, the one
/// administrative read a server may carry for its caller. The route answers nothing else,
/// so there is no authority to narrow; `acting_server_installed` says the acting server is
/// one the installation registered, not an instance, which acts with what someone pushed.
pub async fn authorize_factory_read(
    hub: &HubState,
    catalog: Arc<HubCatalog>,
    profile_id: &HubProfileId,
    subject: AuthenticatedSubject,
    request: AdminAuthorizationRequest,
    acting_server_installed: bool,
) -> std::result::Result<(Arc<HubCatalog>, HubProfile, AuthenticatedSubject), Box<Response>> {
    authorize(
        hub,
        catalog,
        profile_id,
        subject,
        request,
        acting_server_installed,
    )
    .await
}

/// Record a scoped tenant viewer decision against the exact registered App.
/// Ordinary administrative routes and their policies remain independent.
pub async fn authorize_browser_viewer_tenant_read(
    hub: &HubState,
    catalog: Arc<HubCatalog>,
    profile_id: &HubProfileId,
    subject: AuthenticatedSubject,
    viewer: crate::BrowserViewer,
    session_valid: bool,
) -> std::result::Result<(Arc<HubCatalog>, HubProfile, AuthenticatedSubject), Box<Response>> {
    let operation = match viewer {
        crate::BrowserViewer::Actors => AdministrativeOperation::ActorsRead,
        crate::BrowserViewer::Tasks => AdministrativeOperation::TasksRead,
        crate::BrowserViewer::Usage => AdministrativeOperation::UsageRead,
        crate::BrowserViewer::Overview => AdministrativeOperation::OverviewRead,
        crate::BrowserViewer::Audit => return Err(Box::new(StatusCode::FORBIDDEN.into_response())),
    };
    let Some(profile) = catalog.profile(profile_id).cloned() else {
        return Err(Box::new(StatusCode::NOT_FOUND.into_response()));
    };
    let Some(target) = hub.browser_viewer_target(viewer) else {
        return Err(Box::new(StatusCode::FORBIDDEN.into_response()));
    };
    let trace = TraceId::parse(&subject.audit.trace_id)
        .map_err(|err| Box::new(internal_error_response(err)))?;
    let decision = if session_valid {
        hub.browser_viewer_decision(&catalog, profile_id, &subject, viewer, true)
            .await
            .map_err(|_| Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response()))?
    } else {
        None
    };
    let decision = decision.unwrap_or_else(|| {
        PolicyDecision::deny(
            profile_id.clone(),
            HubAction::ResourcesRead,
            target.clone(),
            crate::control_plane::PolicyReasonCode::PolicyDeny,
            trace,
        )
    });
    record_admin_audit(
        hub,
        &profile,
        &subject,
        AdminAuditRecord {
            access: AdministrativeAccess::Read,
            target: crate::audit::owner_policy_target(catalog.registry(), &target)
                .map_err(|err| Box::new(internal_error_response(err)))?,
            decision: decision.clone(),
            operation,
        },
    )
    .await
    .map_err(|err| Box::new(internal_error_response(err)))?;
    if decision.effect != PolicyEffect::Allow {
        return Err(Box::new(StatusCode::FORBIDDEN.into_response()));
    }
    Ok((catalog, profile, subject))
}

async fn authorize(
    hub: &HubState,
    catalog: Arc<HubCatalog>,
    profile_id: &HubProfileId,
    subject: AuthenticatedSubject,
    request: AdminAuthorizationRequest,
    server_may_carry: bool,
) -> std::result::Result<(Arc<HubCatalog>, HubProfile, AuthenticatedSubject), Box<Response>> {
    let Some(profile) = catalog.profile(profile_id).cloned() else {
        return Err(Box::new(StatusCode::NOT_FOUND.into_response()));
    };
    let trace_id = match TraceId::parse(&subject.audit.trace_id) {
        Ok(trace_id) => trace_id,
        Err(err) => return Err(Box::new(internal_error_response(err))),
    };
    let decision = catalog.decide(PolicyRequest {
        principal: &subject.principal,
        profile: profile_id,
        action: request.action.clone(),
        target: &request.target,
        trace_id: &trace_id,
    });
    // A registered server acting for its caller never reaches an administrative route:
    // this decision does not narrow to the permissions its exchanged token carries.
    let decision = if subject.delegation.is_some() && !server_may_carry {
        PolicyDecision {
            effect: PolicyEffect::Deny,
            reason: crate::control_plane::PolicyReasonCode::UndeclaredTarget,
            granted: Default::default(),
            ..decision
        }
    } else {
        decision
    };
    if let Err(err) = record_admin_audit(
        hub,
        &profile,
        &subject,
        AdminAuditRecord {
            access: administrative_access(catalog.registry(), &request.action)
                .map_err(|error| Box::new(internal_error_response(error)))?,
            target: request.audit_target.unwrap_or(
                crate::audit::owner_policy_target(catalog.registry(), &request.target)
                    .map_err(|error| Box::new(internal_error_response(error)))?,
            ),
            decision: decision.clone(),
            operation: request.operation,
        },
    )
    .await
    {
        return Err(Box::new(internal_error_response(err)));
    }
    if decision.effect != PolicyEffect::Allow {
        tracing::warn!(
            profile = %profile_id,
            principal = %subject.principal.id,
            action = ?request.action,
            reason = ?decision.reason,
            "hub admin request denied"
        );
        return Err(Box::new(StatusCode::FORBIDDEN.into_response()));
    }

    Ok((catalog, profile, subject))
}

struct AdminAuditRecord {
    access: AdministrativeAccess,
    target: AuditTarget,
    decision: PolicyDecision,
    operation: AdministrativeOperation,
}

#[derive(Debug, Clone, Copy)]
pub enum AdminOperationStatus {
    Succeeded,
    Rejected,
    Failed,
}

pub struct AdminOperationAuditRecord {
    pub audit_target: Option<AuditTarget>,
    pub action: PolicyAction,
    pub operation: AdministrativeOperation,
    pub started_at: Instant,
    pub status: AdminOperationStatus,
    pub failure: Option<AdminOperationFailure>,
}

pub async fn record_hub_operation_audit(
    hub: &HubState,
    profile: &HubProfile,
    subject: &AuthenticatedSubject,
    catalog: &HubCatalog,
    target: PolicyTarget,
    record: AdminOperationAuditRecord,
) -> anyhow::Result<()> {
    use crate::audit::{HubReason, code_reason};
    let (outcome, reason) = match (record.status, record.failure) {
        (AdminOperationStatus::Succeeded, _) => (AuditOutcome::Success, None),
        (AdminOperationStatus::Rejected, Some(failure))
        | (AdminOperationStatus::Failed, Some(failure)) => {
            (AuditOutcome::Failure, Some(code_reason(failure)))
        }
        (AdminOperationStatus::Rejected, None) => (
            AuditOutcome::Failure,
            Some(HubReason::InvalidRequest.into()),
        ),
        (AdminOperationStatus::Failed, None) => (
            AuditOutcome::Failure,
            Some(HubReason::InternalFailure.into()),
        ),
    };
    let target = match record.audit_target {
        Some(target) => target,
        None => crate::audit::owner_policy_target(catalog.registry(), &target)?,
    };
    let detail = crate::audit::hub_audit().detail(&AdminCompletion {
        profile: profile.id.clone(),
        operation: record.operation,
        access: administrative_access(catalog.registry(), &record.action)?,
        duration_ms: u64::try_from(record.started_at.elapsed().as_millis())?,
        invocation: subject.audit_invocation(),
    })?;
    let draft = subject.audit_draft(detail, outcome).target(target);
    let draft = match reason {
        Some(reason) => draft.reason(reason),
        None => draft,
    }
    .build()?;
    hub.audit_writer().await.record_completion(draft).await;
    Ok(())
}

fn administrative_access(
    registry: &crate::contract::CatalogRegistry,
    action: &PolicyAction,
) -> anyhow::Result<AdministrativeAccess> {
    Ok(match action {
        PolicyAction::Kernel(HubAction::AdminRead) => AdministrativeAccess::Read,
        PolicyAction::Kernel(_) => AdministrativeAccess::Write,
        PolicyAction::Registered(handle) => {
            registry.check_action(handle)?;
            match registry
                .descriptor(handle.name())
                .ok_or_else(|| anyhow::anyhow!("owner action audit descriptor is unbound"))?
                .access
            {
                ActionAccess::Read => AdministrativeAccess::Read,
                ActionAccess::Write => AdministrativeAccess::Write,
            }
        }
    })
}

async fn record_admin_audit(
    hub: &HubState,
    profile: &HubProfile,
    subject: &AuthenticatedSubject,
    record: AdminAuditRecord,
) -> anyhow::Result<()> {
    let detail = crate::audit::hub_audit().detail(&AdminAdmission {
        profile: profile.id.clone(),
        operation: record.operation,
        access: record.access,
        invocation: subject.audit_invocation(),
    })?;
    let draft =
        crate::audit::policy_draft(subject, record.target, detail, &record.decision).build()?;
    hub.record_audit(draft).await
}
