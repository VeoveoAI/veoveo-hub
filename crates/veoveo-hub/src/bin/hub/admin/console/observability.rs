//! Browser-only operational metadata readers. Every endpoint requires its own
//! installed App's signed provenance, current permission and live browser session.
use std::{sync::Arc, time::Duration};

use axum::{
    Json,
    extract::{Extension, Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use veoveo_audit_contract::AuditTraceId;
use veoveo_hub::{
    AuthenticatedSubject, BrowserViewer, HubCatalog,
    computers::AgentSession,
    contract::{DailyUsageRow, UsageScope},
    http::action_audit::authorize_browser_viewer_tenant_read,
    observability::{
        Actor, MAX_ACTORS_PAGE, MAX_TASKS_PAGE, ObservedTask, ReadScope, ServerParticipant,
        ServerPosition, TaskFilter, TaskPosition,
    },
    problem::Problem,
    usage::{DailyUsagePosition, MAX_USAGE_PAGE},
};
use veoveo_hub_sdk::CanonicalTaskId;
use veoveo_types::{PrincipalId, ServerSlug, Sha256Digest};

use super::audit::current_session;
use crate::{admin::admin_profile_id, runtime::AdminState};

const READ_DEADLINE: Duration = Duration::from_secs(10);
const MAX_CURSOR_BYTES: usize = 4096;
const TASK_COVERAGE: &str = "retained_observations";
const USAGE_COVERAGE: &str = "installation_database_only";

#[derive(Debug, Copy, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ActorView {
    #[default]
    Principals,
    Servers,
    Sessions,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActorParameters {
    #[serde(default)]
    scope: UsageScope,
    principal: Option<PrincipalId>,
    #[serde(default)]
    view: ActorView,
    server: Option<ServerSlug>,
    search: Option<String>,
    cursor: Option<String>,
    limit: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TaskParameters {
    #[serde(default)]
    scope: UsageScope,
    principal: Option<PrincipalId>,
    task: Option<CanonicalTaskId>,
    server: Option<ServerSlug>,
    parent: Option<CanonicalTaskId>,
    trace: Option<AuditTraceId>,
    session: Option<Sha256Digest>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    cursor: Option<String>,
    limit: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UsageParameters {
    #[serde(default)]
    scope: UsageScope,
    principal: Option<PrincipalId>,
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    cursor: Option<String>,
    limit: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OverviewParameters {
    #[serde(default)]
    scope: UsageScope,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ActorPage {
    scope: UsageScope,
    rows: Vec<Actor>,
    view: ActorView,
    servers: Vec<ServerParticipant>,
    sessions: Vec<AgentSession>,
    sessions_truncated: bool,
    next_cursor: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TaskPage {
    scope: UsageScope,
    rows: Vec<ObservedTask>,
    remaining_count: u64,
    next_cursor: Option<String>,
    coverage: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UsagePage {
    scope: UsageScope,
    from: NaiveDate,
    to: NaiveDate,
    rows: Vec<DailyUsageRow>,
    next_cursor: Option<String>,
    coverage: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Overview {
    scope: UsageScope,
    retained_task_count: u64,
    recent_tasks: Vec<ObservedTask>,
    task_coverage: &'static str,
    task_page_truncated: bool,
    usage_day: NaiveDate,
    usage_rows: Vec<DailyUsageRow>,
    usage_coverage: &'static str,
    usage_page_truncated: bool,
}

fn invalid(detail: &'static str) -> Box<Response> {
    Box::new(
        Problem::new(
            StatusCode::BAD_REQUEST,
            "invalid-request",
            "Invalid request",
        )
        .detail(detail)
        .into_response(),
    )
}
fn unavailable() -> Box<Response> {
    Box::new(StatusCode::SERVICE_UNAVAILABLE.into_response())
}
fn answer<T: Serialize>(body: T) -> Response {
    ([(header::CACHE_CONTROL, "private, no-store")], Json(body)).into_response()
}

async fn admit(
    state: &AdminState,
    profile: String,
    subject: AuthenticatedSubject,
    viewer: BrowserViewer,
    scope: UsageScope,
    filter: Option<&PrincipalId>,
) -> Result<(Arc<HubCatalog>, ReadScope), Box<Response>> {
    let profile =
        admin_profile_id(profile).ok_or_else(|| Box::new(StatusCode::NOT_FOUND.into_response()))?;
    let session_valid = current_session(state, &profile, &subject).await;
    if !session_valid && scope == UsageScope::Own {
        return Err(Box::new(StatusCode::FORBIDDEN.into_response()));
    }
    let catalog = state.catalog.current();
    let (catalog, subject) = match scope {
        UsageScope::Own => {
            match tokio::time::timeout(
                READ_DEADLINE,
                state
                    .hub_state
                    .admits_browser_viewer(&catalog, &profile, &subject, viewer),
            )
            .await
            {
                Ok(Ok(true)) => (catalog, subject),
                Ok(Ok(false)) => return Err(Box::new(StatusCode::FORBIDDEN.into_response())),
                _ => return Err(unavailable()),
            }
        }
        UsageScope::Tenant => match tokio::time::timeout(
            READ_DEADLINE,
            authorize_browser_viewer_tenant_read(
                &state.hub_state,
                catalog,
                &profile,
                subject,
                viewer,
                session_valid,
            ),
        )
        .await
        {
            Ok(Ok((catalog, _, subject))) => (catalog, subject),
            Ok(Err(response)) => return Err(response),
            Err(_) => return Err(unavailable()),
        },
    };
    let read = ReadScope::new(&subject, profile, scope)
        .map_err(|_| Box::new(StatusCode::FORBIDDEN.into_response()))?;
    read.principal(filter)
        .map_err(|_| Box::new(StatusCode::FORBIDDEN.into_response()))?;
    Ok((catalog, read))
}

fn limit(value: Option<u16>, default: u16, maximum: u16) -> Result<u16, Box<Response>> {
    let value = value.unwrap_or(default);
    if value == 0 || value > maximum {
        return Err(invalid("the page limit is outside its bound"));
    }
    Ok(value)
}

/// A cursor is a position bound to the same view and admitted scope. The actual
/// query always rechecks the scope; a cursor supplies no authority.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor<T> {
    binding: String,
    position: T,
}

fn binding<T: Serialize>(
    read: &ReadScope,
    viewer: &str,
    filters: T,
) -> Result<String, Box<Response>> {
    let bytes = serde_json::to_vec(&(
        viewer,
        &read.tenant,
        &read.profile,
        read.scope,
        &read.actor.id,
        read.actor.kind,
        &read.actor.issuer,
        &read.actor.subject,
        &read.actor.data_labels,
        filters,
    ))
    .map_err(|_| unavailable())?;
    Ok(hex::encode(Sha256::digest(bytes)))
}
fn decode<T: DeserializeOwned>(
    binding: &str,
    cursor: Option<&str>,
) -> Result<Option<T>, Box<Response>> {
    let Some(cursor) = cursor else {
        return Ok(None);
    };
    if cursor.len() > MAX_CURSOR_BYTES {
        return Err(invalid("the cursor exceeds its limit"));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|_| invalid("the cursor is malformed"))?;
    let decoded: Cursor<T> =
        serde_json::from_slice(&bytes).map_err(|_| invalid("the cursor is malformed"))?;
    if decoded.binding != binding {
        return Err(invalid("the cursor belongs to another view"));
    }
    Ok(Some(decoded.position))
}
fn encode<T: Serialize>(
    binding: String,
    cursor: Option<T>,
) -> Result<Option<String>, Box<Response>> {
    let Some(position) = cursor else {
        return Ok(None);
    };
    let data = serde_json::to_vec(&Cursor { binding, position }).map_err(|_| unavailable())?;
    let encoded = URL_SAFE_NO_PAD.encode(data);
    if encoded.len() > MAX_CURSOR_BYTES {
        return Err(unavailable());
    }
    Ok(Some(encoded))
}

pub(crate) async fn actors(
    State(state): State<AdminState>,
    Path(profile): Path<String>,
    Extension(subject): Extension<AuthenticatedSubject>,
    Query(parameters): Query<ActorParameters>,
) -> Response {
    match actors_read(&state, profile, subject, parameters).await {
        Ok(response) => response,
        Err(response) => *response,
    }
}
async fn actors_read(
    state: &AdminState,
    profile: String,
    subject: AuthenticatedSubject,
    parameters: ActorParameters,
) -> Result<Response, Box<Response>> {
    let session_subject = (parameters.view == ActorView::Sessions).then(|| subject.clone());
    if parameters.view == ActorView::Sessions && parameters.scope != UsageScope::Own {
        return Err(Box::new(StatusCode::FORBIDDEN.into_response()));
    }
    let (catalog, read) = admit(
        state,
        profile,
        subject,
        BrowserViewer::Actors,
        parameters.scope,
        parameters.principal.as_ref(),
    )
    .await?;
    if let Some(subject) = session_subject {
        if parameters.cursor.is_some()
            || parameters.limit.is_some()
            || parameters.server.is_some()
            || parameters.search.is_some()
            || parameters.principal.is_some()
        {
            return Err(invalid(
                "agent sessions read one fixed recent page for the caller",
            ));
        }
        let sessions = state
            .hub_state
            .observed_agent_sessions(&state.catalog, &read.profile, &subject)
            .await
            .map_err(|_| unavailable())?
            .ok_or_else(|| Box::new(StatusCode::NOT_FOUND.into_response()))?;
        return Ok(answer(ActorPage {
            scope: read.scope,
            view: parameters.view,
            rows: Vec::new(),
            servers: Vec::new(),
            sessions: sessions.rows,
            sessions_truncated: sessions.truncated,
            next_cursor: None,
        }));
    }
    let limit = limit(parameters.limit, 50, MAX_ACTORS_PAGE)?;
    let search = parameters
        .search
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if search.is_some_and(|value| value.len() > 128 || value.chars().any(char::is_control)) {
        return Err(invalid(
            "actor search must contain at most 128 bytes of text",
        ));
    }
    let binding = binding(
        &read,
        "actors",
        (
            parameters.view,
            &parameters.principal,
            &parameters.server,
            search,
        ),
    )?;
    if parameters.view == ActorView::Servers {
        if parameters.principal.is_some() {
            return Err(invalid("server view does not name a principal"));
        }
        let after = decode::<ServerPosition>(&binding, parameters.cursor.as_deref())?;
        let (servers, next) = tokio::time::timeout(
            READ_DEADLINE,
            state.hub_state.observed_servers(
                &read,
                parameters.server.as_ref(),
                search,
                after.as_ref(),
                limit,
            ),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
        return Ok(answer(ActorPage {
            scope: read.scope,
            view: parameters.view,
            rows: Vec::new(),
            servers,
            sessions: Vec::new(),
            sessions_truncated: false,
            next_cursor: encode(binding, next)?,
        }));
    }
    if parameters.server.is_some() {
        return Err(invalid("server filter requires the server view"));
    }
    let after = decode::<PrincipalId>(&binding, parameters.cursor.as_deref())?;
    let (rows, next) = tokio::time::timeout(
        READ_DEADLINE,
        state.hub_state.observed_actors(
            &catalog,
            &read,
            parameters.principal.as_ref(),
            after.as_ref(),
            search,
            limit,
        ),
    )
    .await
    .map_err(|_| unavailable())?
    .map_err(|_| unavailable())?;
    Ok(answer(ActorPage {
        scope: read.scope,
        rows,
        view: parameters.view,
        servers: Vec::new(),
        sessions: Vec::new(),
        sessions_truncated: false,
        next_cursor: encode(binding, next)?,
    }))
}

pub(crate) async fn tasks(
    State(state): State<AdminState>,
    Path(profile): Path<String>,
    Extension(subject): Extension<AuthenticatedSubject>,
    Query(parameters): Query<TaskParameters>,
) -> Response {
    match tasks_read(&state, profile, subject, parameters).await {
        Ok(response) => response,
        Err(response) => *response,
    }
}
async fn tasks_read(
    state: &AdminState,
    profile: String,
    subject: AuthenticatedSubject,
    parameters: TaskParameters,
) -> Result<Response, Box<Response>> {
    let (catalog, read) = admit(
        state,
        profile,
        subject,
        BrowserViewer::Tasks,
        parameters.scope,
        parameters.principal.as_ref(),
    )
    .await?;
    if parameters.session.is_some() && read.scope != UsageScope::Own {
        return Err(Box::new(StatusCode::FORBIDDEN.into_response()));
    }
    let limit = limit(parameters.limit, 20, MAX_TASKS_PAGE)?;
    if let (Some(from), Some(to)) = (parameters.from, parameters.to)
        && from >= to
    {
        return Err(invalid("`from` must precede `to`"));
    }
    let binding = binding(
        &read,
        "tasks",
        (
            &parameters.principal,
            &parameters.task,
            &parameters.server,
            &parameters.parent,
            &parameters.trace,
            &parameters.session,
            parameters.from,
            parameters.to,
        ),
    )?;
    let after = decode::<TaskPosition>(&binding, parameters.cursor.as_deref())?;
    let filter = TaskFilter {
        principal: parameters.principal,
        task: parameters.task,
        server: parameters.server,
        parent: parameters.parent,
        trace: parameters.trace,
        session: parameters.session,
        from: parameters.from,
        to: parameters.to,
        after,
    };
    let (rows, remaining_count, next) = state
        .hub_state
        .observed_tasks(&catalog, &read, &filter, limit)
        .await
        .map_err(|_| unavailable())?;
    Ok(answer(TaskPage {
        scope: read.scope,
        rows,
        remaining_count,
        next_cursor: encode(binding, next)?,
        coverage: TASK_COVERAGE,
    }))
}

pub(crate) async fn usage(
    State(state): State<AdminState>,
    Path(profile): Path<String>,
    Extension(subject): Extension<AuthenticatedSubject>,
    Query(parameters): Query<UsageParameters>,
) -> Response {
    match usage_read(&state, profile, subject, parameters).await {
        Ok(response) => response,
        Err(response) => *response,
    }
}
async fn usage_read(
    state: &AdminState,
    profile: String,
    subject: AuthenticatedSubject,
    parameters: UsageParameters,
) -> Result<Response, Box<Response>> {
    let (_, read) = admit(
        state,
        profile,
        subject,
        BrowserViewer::Usage,
        parameters.scope,
        parameters.principal.as_ref(),
    )
    .await?;
    let today = Utc::now().date_naive();
    let from = parameters.from.unwrap_or(today - TimeDelta::days(6));
    let to = parameters.to.unwrap_or(today + TimeDelta::days(1));
    if from >= to || (to - from).num_days() > 366 {
        return Err(invalid("`from` must precede `to` by at most 366 days"));
    }
    let limit = limit(parameters.limit, 50, MAX_USAGE_PAGE)?;
    let binding = binding(&read, "usage", (&parameters.principal, from, to))?;
    let after = decode::<DailyUsagePosition>(&binding, parameters.cursor.as_deref())?;
    let (rows, next) = tokio::time::timeout(
        READ_DEADLINE,
        state.hub_state.observed_usage(
            &read,
            parameters.principal.as_ref(),
            from,
            to,
            after,
            limit,
        ),
    )
    .await
    .map_err(|_| unavailable())?
    .map_err(|_| unavailable())?;
    Ok(answer(UsagePage {
        scope: read.scope,
        from,
        to,
        rows,
        next_cursor: encode(binding, next)?,
        coverage: USAGE_COVERAGE,
    }))
}

pub(crate) async fn overview(
    State(state): State<AdminState>,
    Path(profile): Path<String>,
    Extension(subject): Extension<AuthenticatedSubject>,
    Query(parameters): Query<OverviewParameters>,
) -> Response {
    match overview_read(&state, profile, subject, parameters).await {
        Ok(response) => response,
        Err(response) => *response,
    }
}
async fn overview_read(
    state: &AdminState,
    profile: String,
    subject: AuthenticatedSubject,
    parameters: OverviewParameters,
) -> Result<Response, Box<Response>> {
    let (catalog, read) = admit(
        state,
        profile,
        subject,
        BrowserViewer::Overview,
        parameters.scope,
        None,
    )
    .await?;
    let day = Utc::now().date_naive();
    let filter = TaskFilter::default();
    let (tasks, usage) = tokio::join!(
        state.hub_state.observed_tasks(&catalog, &read, &filter, 10),
        state
            .hub_state
            .observed_usage(&read, None, day, day + TimeDelta::days(1), None, 20)
    );
    let (recent_tasks, retained_task_count, task_next) = tasks.map_err(|_| unavailable())?;
    let (usage_rows, usage_next) = usage.map_err(|_| unavailable())?;
    Ok(answer(Overview {
        scope: read.scope,
        retained_task_count,
        recent_tasks,
        task_coverage: TASK_COVERAGE,
        task_page_truncated: task_next.is_some(),
        usage_day: day,
        usage_rows,
        usage_coverage: USAGE_COVERAGE,
        usage_page_truncated: usage_next.is_some(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn continuation_is_bound_to_the_read() {
        let cursor = encode("own-actors".into(), Some("fixture-a".to_owned()))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode::<String>("own-actors", Some(&cursor))
                .unwrap()
                .as_deref(),
            Some("fixture-a")
        );
        assert!(decode::<String>("tenant-actors", Some(&cursor)).is_err());
        assert!(decode::<String>("own-tasks", Some(&cursor)).is_err());
        assert!(decode::<String>("own-actors", Some("not-base64!")).is_err());
    }
}
