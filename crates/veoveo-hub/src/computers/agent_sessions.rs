//! The admitted owner's bounded native session-list projection. No Computer
//! startup, arbitrary path, credential, session title, transcript or raw ID.
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Utc};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio_util::task::AbortOnDropHandle;
use veoveo_hub_sdk::HubProfileId;
use veoveo_types::Sha256Digest;

use super::{ComputerId, provisioning::phase};
use crate::{
    AuthenticatedSubject, BrowserViewer, HubCatalogHandle, HubState,
    observability::reported_session,
};

const SESSION_LIMIT: usize = 50;
const BYTE_LIMIT: usize = 512 * 1024;
const DEADLINE: Duration = Duration::from_secs(8);
const SESSION_PATH: &str = "/api/session?limit=50&order=desc";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSession {
    pub session: Sha256Digest,
    pub parent: Option<Sha256Digest>,
    pub agent: Option<String>,
    pub model: Option<ReportedModel>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub outcome: Option<ReportedOutcome>,
}
#[derive(Debug, Clone, Serialize)]
pub struct ReportedModel {
    pub provider: String,
    pub id: String,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportedOutcome {
    Succeeded,
    Failed,
    Interrupted,
}

#[derive(Debug, Clone)]
pub struct AgentSessions {
    pub rows: Vec<AgentSession>,
    pub truncated: bool,
}

// Deserialize only the protocol's metadata columns. Private fields from the
// native document are ignored and never copied into the returned type.
#[derive(Deserialize)]
struct NativePage {
    data: Vec<NativeSession>,
    cursor: NativeCursor,
}
#[derive(Deserialize)]
struct NativeCursor {
    next: Option<serde::de::IgnoredAny>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NativeSession {
    id: String,
    #[serde(rename = "parentID")]
    parent: Option<String>,
    agent: Option<String>,
    model: Option<NativeModel>,
    time: NativeTime,
    outcome: Option<ReportedOutcome>,
}
#[derive(Deserialize)]
struct NativeModel {
    id: String,
    #[serde(rename = "providerID")]
    provider: String,
}
#[derive(Deserialize)]
struct NativeTime {
    created: i64,
    updated: i64,
    idle: Option<i64>,
}

fn reported_name(value: String) -> Option<String> {
    (!value.is_empty()
        && value.len() <= 160
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'+')
        }))
    .then_some(value)
}
fn project(subject: &AuthenticatedSubject, bytes: &[u8]) -> Result<AgentSessions> {
    ensure!(
        bytes.len() <= BYTE_LIMIT,
        "native session list exceeded its byte limit"
    );
    let native: NativePage = serde_json::from_slice(bytes)
        .map_err(|_| anyhow::anyhow!("invalid native session metadata"))?;
    ensure!(
        native.data.len() <= SESSION_LIMIT,
        "native session list exceeded its row limit"
    );
    let rows = native
        .data
        .into_iter()
        .filter_map(|row| {
            Some(AgentSession {
                session: reported_session(subject, &row.id)?,
                parent: row
                    .parent
                    .as_deref()
                    .and_then(|id| reported_session(subject, id)),
                agent: row.agent.and_then(reported_name),
                model: row.model.and_then(|model| {
                    Some(ReportedModel {
                        provider: reported_name(model.provider)?,
                        id: reported_name(model.id)?,
                    })
                }),
                created_at: DateTime::from_timestamp_millis(row.time.created)?,
                updated_at: DateTime::from_timestamp_millis(row.time.updated)?,
                ended_at: row.time.idle.and_then(DateTime::from_timestamp_millis),
                outcome: row.outcome,
            })
        })
        .collect();
    Ok(AgentSessions {
        rows,
        truncated: native.cursor.next.is_some(),
    })
}

impl HubState {
    /// Read only a live admitted Computer family that belongs to this caller.
    /// The caller is the signed Actors App reader, with its original Computer client.
    pub async fn observed_agent_sessions(
        &self,
        catalog: &HubCatalogHandle,
        profile: &HubProfileId,
        subject: &AuthenticatedSubject,
    ) -> Result<Option<AgentSessions>> {
        tokio::time::timeout(DEADLINE, async {
            let current = catalog.current();
            let config = current
                .runtime
                .as_ref()
                .and_then(|r| r.computers.as_ref())
                .context("Computer configuration unavailable")?;
            let tenant = subject
                .actor
                .tenant
                .as_ref()
                .context("caller has no tenant")?;
            let Some(computer) = self
                .hub_store()
                .owned_computer(tenant, &subject.actor.id)
                .await?
            else {
                return Ok(None);
            };
            if !self
                .session_reader(catalog, profile, subject, &computer.id)
                .await?
            {
                return Ok(None);
            }
            let provisioner = config.installation.for_computer(&computer)?;
            let Some(sandbox) = provisioner.sandbox(&computer.native_name()).await? else {
                return Ok(None);
            };
            if phase(&sandbox) != openshell_sdk::raw::proto::SandboxPhase::Ready
                || computer.operation.is_some()
                || computer.failure.is_some()
            {
                return Ok(None);
            }
            provisioner.validate_sandbox(&computer, &sandbox)?;
            let (socket, forward) = provisioner
                .gateway
                .stream(computer.native_name(), provisioner.config.port)
                .await?;
            let _forward = AbortOnDropHandle::new(forward);
            if !self
                .session_reader(catalog, profile, subject, &computer.id)
                .await?
            {
                return Ok(None);
            }
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(socket)).await?;
            let _connection = AbortOnDropHandle::new(tokio::spawn(async move {
                let _ = connection.await;
            }));
            let request = Request::get(SESSION_PATH)
                .header(header::HOST, "127.0.0.1")
                .header(header::ACCEPT, "application/json")
                .body(Body::empty())?;
            let response = sender.send_request(request).await?;
            ensure!(
                response.status() == StatusCode::OK,
                "native session list unavailable"
            );
            let bytes = to_bytes(Body::new(response.into_body()), BYTE_LIMIT)
                .await
                .map_err(|_| anyhow::anyhow!("native session response unavailable"))?;
            if !self
                .session_reader(catalog, profile, subject, &computer.id)
                .await?
            {
                return Ok(None);
            }
            Ok(Some(project(subject, &bytes)?))
        })
        .await
        .context("native session read deadline")?
    }

    async fn session_reader(
        &self,
        catalog: &HubCatalogHandle,
        profile: &HubProfileId,
        subject: &AuthenticatedSubject,
        computer: &ComputerId,
    ) -> Result<bool> {
        let current = catalog.current();
        let Some(config) = current.control_plane().computers.as_ref() else {
            return Ok(false);
        };
        let Some(family) = subject.access_token.session_family.as_ref() else {
            return Ok(false);
        };
        let Some(resource) = current.profile(profile) else {
            return Ok(false);
        };
        if &config.profile != profile
            || config.oauth_client != subject.access_token.oauth_client_id
            || subject.access_token.expires_at <= Utc::now()
            || subject.actor.id != subject.principal.id
            || subject.actor.kind != subject.principal.kind
            || subject.actor.tenant != subject.principal.tenant
            || subject.actor.subject != subject.principal.subject
            || !self
                .admits_browser_viewer(&current, profile, subject, BrowserViewer::Actors)
                .await?
            || !self
                .access_token_session_valid(
                    &resource.protected_resource,
                    &resource.authorization_server,
                    &subject.access_token,
                    &subject.principal,
                )
                .await?
        {
            return Ok(false);
        }
        if let Some(jwt) = &subject.access_token.jwt_id
            && self
                .jwt_revocation(profile, &subject.access_token.issuer, jwt, Utc::now())
                .await?
                .is_some()
        {
            return Ok(false);
        }
        let Some(session) = self
            .computer_family_browser_session(&current, config, computer, family)
            .await?
        else {
            return Ok(false);
        };
        let principal = session.principal();
        Ok(principal.id == subject.actor.id
            && principal.tenant == subject.actor.tenant
            // The attached refresh family retains its IdP issuer; the verified
            // browser bearer has the Hub issuer. The session policy above
            // checks that token issuer against the verified principal.
            && principal.kind == subject.actor.kind
            && principal.subject == subject.actor.subject
            && session.computer().operation.is_none()
            && session.computer().failure.is_none())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_projection_drops_private_fields_and_scopes_lineage() {
        let subject = crate::mcp::task_ownership_tests::subject();
        let data = serde_json::json!({"data":[{
            "id":"ses_parent","agent":"build","title":"private title","time":{"created":1760000000000_i64,"updated":1760000000000_i64},
            "model":{"providerID":"deepinfra","id":"fixture/model"},"location":{"path":"private/path"},"cost":"100"
        },{
            "id":"ses_child","parentID":"ses_parent","time":{"created":1760000000000_i64,"updated":1760000001000_i64,"idle":1760000001000_i64},"outcome":"succeeded","permissions":["private"]
        }],"cursor":{"next":"raw cursor"}});
        let projected = project(&subject, &serde_json::to_vec(&data).unwrap()).unwrap();
        assert_eq!(projected.rows.len(), 2);
        assert!(projected.truncated);
        assert_eq!(
            projected.rows[1].parent.as_ref(),
            Some(&projected.rows[0].session)
        );
        let json = serde_json::to_string(&projected.rows).unwrap();
        for private in [
            "ses_parent",
            "ses_child",
            "private title",
            "private/path",
            "permissions",
            "raw cursor",
            "cost",
        ] {
            assert!(!json.contains(private));
        }
        let mut another_client = subject.clone();
        another_client.access_token.oauth_client_id = "other-client".parse().unwrap();
        assert_ne!(
            project(&another_client, &serde_json::to_vec(&data).unwrap())
                .unwrap()
                .rows[0]
                .session,
            projected.rows[0].session
        );
    }
}
