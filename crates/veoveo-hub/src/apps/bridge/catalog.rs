//! Private, read-only live catalog for the signed-in browser. All discovery
//! and reads cross the same authenticated MCP path as an ordinary client.
pub(super) mod page;

use super::{
    Answer, AppsService, BEARER_SECONDS, Failure, PersonMcp, pages, request_observation,
    same_origin,
};
use crate::{
    apps::AppView,
    mcp::catalog_view::{
        Capture, CatalogRequest, Changed, Job, Plan, ProviderChange, ReadState, Target,
    },
    problem::Problem,
    request_observation::RequestObservation,
};
use axum::{
    Json,
    body::{Body, Bytes},
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use futures::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha384};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    convert::Infallible,
    time::Duration,
};
use tokio::{sync::mpsc, time::Instant};
use tokio_stream::wrappers::ReceiverStream;
use veoveo_hub_sdk::{
    apps::{APP_MIME_TYPE, is_app_resource, tool_app_link},
    hub::{
        HubDiscovery, HubDiscoveryFailure, HubDiscoveryFailureCode, HubDiscoverySurface as Surface,
    },
    ontology::{EXTENSION_ID, MIME_TYPE, OntologyDescription, OntologyMarker, OntologyReadMarker},
};
use veoveo_types::{ResourceTemplateUri, ResourceUri};

const MAX_IN_FLIGHT: usize = 8;
const MAX_PAGES: usize = 100;
const MAX_ITEMS: usize = 4096;
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_SUMMARY_BYTES: usize = 512 * 1024;

const MAX_REQUEST: usize = 16 * 1024;
const JOB_TIMEOUT: Duration = Duration::from_secs(25);
const REFRESH: Duration = crate::computers::STREAM_ADMISSION_INTERVAL;
const MAX_RETRY: Duration = Duration::from_secs(30);
const POLICY: &str = "default-src 'none'; frame-ancestors 'none'";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Denied,
    Origin,
    Changed,
    Invalid,
    Unavailable,
}

impl From<Failure> for Refusal {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Unauthenticated => Self::Denied,
            Failure::Unavailable(_) => Self::Unavailable,
        }
    }
}

fn refused(reason: Refusal) -> Response {
    let (status, code, title) = match reason {
        Refusal::Denied => (
            StatusCode::UNAUTHORIZED,
            "catalog-sign-in-required",
            "Sign-in required",
        ),
        Refusal::Origin => (
            StatusCode::FORBIDDEN,
            "catalog-origin-refused",
            "Origin refused",
        ),
        Refusal::Changed => (
            StatusCode::CONFLICT,
            "catalog-selection-changed",
            "Catalog changed",
        ),
        Refusal::Invalid => (
            StatusCode::BAD_REQUEST,
            "catalog-invalid-selection",
            "Invalid catalog selection",
        ),
        Refusal::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "catalog-unavailable",
            "Catalog unavailable",
        ),
    };
    pages::private(Problem::new(status, code, title).into_response(), POLICY)
}

struct Admitted {
    principal: veoveo_types::PrincipalId,
    person: PersonMcp,
    plan: Plan,
    capabilities: Value,
    versions: Value,
}

async fn admit(
    apps: &AppsService,
    headers: &HeaderMap,
    observation: &RequestObservation,
) -> Result<Admitted, Refusal> {
    let catalog = apps.catalog.current();
    let (config, session) = crate::computers::app_session(&apps.hub, &catalog, headers)
        .await
        .map_err(|_| Refusal::Unavailable)?
        .ok_or(Refusal::Denied)?;
    let person = apps
        .person(
            &catalog,
            &config,
            &session,
            observation.clone(),
            BEARER_SECONDS,
        )
        .await
        .map_err(|_| Refusal::Unavailable)?;
    let capture = Capture::default();
    let result = match person
        .catalog_request(
            "server/discover",
            Map::new(),
            CatalogRequest::Plan(capture.clone()),
        )
        .await?
    {
        Answer::Result(result) => result,
        Answer::Error(_) => return Err(Refusal::Unavailable),
    };
    let plan = capture.take().ok_or(Refusal::Denied)?;
    Ok(Admitted {
        principal: session.principal().id.clone(),
        person,
        plan,
        capabilities: result["capabilities"].clone(),
        versions: result["supportedVersions"].clone(),
    })
}

fn request_context(apps: &AppsService, request: &Request) -> Result<RequestObservation, Refusal> {
    if !same_origin(request.headers(), apps.origins.host()) {
        return Err(Refusal::Origin);
    }
    request_observation(request).ok_or(Refusal::Unavailable)
}

async fn parameters<T: serde::de::DeserializeOwned>(request: Request) -> Result<T, Refusal> {
    let bytes = axum::body::to_bytes(request.into_body(), MAX_REQUEST)
        .await
        .map_err(|_| Refusal::Invalid)?;
    serde_json::from_slice(&bytes).map_err(|_| Refusal::Invalid)
}

struct ReadInput<T> {
    headers: HeaderMap,
    observation: RequestObservation,
    admitted: Admitted,
    input: T,
}

async fn read_input<T: serde::de::DeserializeOwned>(
    apps: &AppsService,
    request: Request,
) -> Result<ReadInput<T>, Refusal> {
    let observation = request_context(apps, &request)?;
    let headers = request.headers().clone();
    let admitted = admit(apps, &headers, &observation).await?;
    let input = parameters(request).await?;
    Ok(ReadInput {
        headers,
        observation,
        admitted,
        input,
    })
}

fn data_response(result: Result<Value, Refusal>) -> Response {
    match result {
        Ok(value) => pages::private(Json(value).into_response(), POLICY),
        Err(reason) => refused(reason),
    }
}

struct Listed {
    descriptors: Vec<Value>,
    failures: HubDiscovery,
    ttl: Duration,
    provisional: bool,
}

async fn list(person: &PersonMcp, epoch: &str, job: &Job) -> Result<Listed, Refusal> {
    tokio::time::timeout(JOB_TIMEOUT, async {
        let mut descriptors = Vec::new();
        let mut failures = HubDiscovery::default();
        let mut bytes = 0usize;
        let mut ttl = Duration::MAX;
        let mut cursor = None;
        let mut visited = BTreeSet::new();
        let mut identities = BTreeSet::new();
        let state = ReadState::default();
        for _ in 0..MAX_PAGES {
            let mut params = Map::new();
            if let Some(cursor) = cursor.take() {
                params.insert("cursor".into(), Value::String(cursor));
            }
            let result = match person
                .catalog_request(
                    job.method(),
                    params,
                    CatalogRequest::List {
                        epoch: epoch.to_owned(),
                        job: job.clone(),
                        state: state.clone(),
                    },
                )
                .await?
            {
                Answer::Result(result) => result,
                Answer::Error(_) => return Err(Refusal::Unavailable),
            };
            failures.merge(
                super::super::mcp::coverage(result.get("_meta"))
                    .map_err(|_| Refusal::Unavailable)?,
            );
            if let Some(milliseconds) = result["ttlMs"].as_u64() {
                ttl = ttl.min(Duration::from_millis(milliseconds));
            }
            let items = result[job.items_key()]
                .as_array()
                .ok_or(Refusal::Unavailable)?;
            for item in items {
                let id = item[job.identity_key()]
                    .as_str()
                    .ok_or(Refusal::Unavailable)?;
                if id.len() > MAX_REQUEST || !identities.insert(id.to_owned()) {
                    return Err(Refusal::Unavailable);
                }
                bytes = bytes
                    .checked_add(
                        serde_json::to_vec(item)
                            .map_err(|_| Refusal::Unavailable)?
                            .len(),
                    )
                    .ok_or(Refusal::Unavailable)?;
                if bytes > MAX_BYTES || descriptors.len() >= MAX_ITEMS {
                    return Err(Refusal::Unavailable);
                }
                descriptors.push(item.clone());
            }
            match result.get("nextCursor") {
                None | Some(Value::Null) => {
                    return Ok(Listed {
                        descriptors,
                        failures,
                        ttl: if ttl == Duration::MAX { REFRESH } else { ttl },
                        provisional: state.provisional(),
                    });
                }
                Some(Value::String(next))
                    if !next.is_empty()
                        && next.len() <= MAX_REQUEST
                        && visited.insert(next.clone()) =>
                {
                    cursor = Some(next.clone());
                }
                _ => return Err(Refusal::Unavailable),
            }
        }
        Err(Refusal::Unavailable)
    })
    .await
    .map_err(|_| Refusal::Unavailable)?
}

fn descriptor_digest(descriptor: &Value) -> Result<String, Refusal> {
    Ok(format!(
        "sha384:{}",
        hex::encode(Sha384::digest(
            serde_json::to_vec(descriptor).map_err(|_| Refusal::Unavailable)?
        ))
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct AppTarget {
    owner: veoveo_hub_sdk::ServerSlug,
    uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct CatalogApp {
    #[serde(flatten)]
    target: AppTarget,
    path: String,
}

fn app_target(job: &Job, uri: &str) -> Option<(AppView, AppTarget)> {
    let view = AppView::from_uri(uri)?;
    if view.uri() != uri {
        return None;
    }
    match &job.target {
        Target::Provider { server, .. } if server != view.server() => return None,
        Target::Local => return None,
        _ => {}
    }
    let target = AppTarget {
        owner: view.server().clone(),
        uri: view.uri().to_owned(),
    };
    Some((view, target))
}

fn listed_app(job: &Job, descriptor: &Value) -> Option<CatalogApp> {
    if job.surface != Surface::Resources || descriptor["mimeType"] != APP_MIME_TYPE {
        return None;
    }
    let resource: rmcp::model::Resource = serde_json::from_value(descriptor.clone()).ok()?;
    if !is_app_resource(&resource) {
        return None;
    }
    let (view, target) = app_target(job, &resource.uri)?;
    Some(CatalogApp {
        target,
        path: view.path(),
    })
}

fn linked_app(job: &Job, descriptor: &Value) -> Option<AppTarget> {
    if job.surface != Surface::Tools || !descriptor["_meta"]["ui"].is_object() {
        return None;
    }
    let tool: rmcp::model::Tool = serde_json::from_value(descriptor.clone()).ok()?;
    let projection = veoveo_hub_sdk::hub::HubToolName::parse(&tool.name)
        .ok()?
        .projection()
        .ok()?;
    if matches!(&job.target,Target::Provider {server,link} if server != &projection.server || link != &projection.link)
    {
        return None;
    }
    let link = tool_app_link(&tool)?;
    let (_, target) = app_target(job, &link.resource_uri)?;
    (projection.server == target.owner).then_some(target)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct Summary {
    id: String,
    label: String,
    description: String,
    digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ontology: Option<OntologyMarker>,
    contract: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    app: Option<CatalogApp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    app_target: Option<AppTarget>,
    metadata_keys: Vec<String>,
    metadata_keys_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    rhai: Option<veoveo_hub_sdk::rhai::RhaiToolLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metric: Option<veoveo_hub_sdk::ontology::OntologyMetricLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    concept: Option<veoveo_hub_sdk::ontology::OntologyConceptLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actions: Option<veoveo_hub_sdk::ontology::OntologyActionsLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    relationships: Option<veoveo_hub_sdk::ontology::OntologyRelationshipsLink>,
}

fn summarize(plan: &Plan, job: &Job, listed: &Listed) -> Result<Vec<Summary>, Refusal> {
    let summaries = listed
        .descriptors
        .iter()
        .map(|item| {
            let id = item[job.identity_key()]
                .as_str()
                .ok_or(Refusal::Unavailable)?;
            let label = item["title"]
                .as_str()
                .filter(|title| !title.is_empty())
                .or_else(|| item["name"].as_str())
                .unwrap_or(id);
            let marker = if job.surface == Surface::ResourceTemplates {
                serde_json::from_value::<OntologyMarker>(item["_meta"][EXTENSION_ID].clone())
                    .ok()
                    .filter(|marker| {
                        ResourceTemplateUri::new(id)
                            .is_ok_and(|template| marker.validate(&template).is_ok())
                    })
            } else {
                None
            };
            let metadata_keys = item["_meta"]
                .as_object()
                .map(|meta| {
                    meta.keys()
                        .filter(|key| key.len() <= 256)
                        .take(64)
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let metadata_keys_truncated = item["_meta"]
                .as_object()
                .is_some_and(|meta| meta.len() != metadata_keys.len());
            Ok(Summary {
                id: id.to_owned(),
                label: label.chars().take(256).collect(),
                description: item["description"]
                    .as_str()
                    .unwrap_or_default()
                    .chars()
                    .take(512)
                    .collect(),
                digest: descriptor_digest(item)?,
                ontology: marker,
                app: listed_app(job, item),
                app_target: linked_app(job, item),
                metadata_keys,
                metadata_keys_truncated,
                contract: item["mimeType"] == "application/json"
                    && plan
                        .contracts
                        .iter()
                        .any(|contract| contract.matches(job, id)),
                rhai: if job.surface == Surface::Tools {
                    serde_json::from_value(
                        item["_meta"][veoveo_hub_sdk::rhai::EXTENSION_ID].clone(),
                    )
                    .ok()
                } else {
                    None
                },
                metric: if job.surface == Surface::Tools {
                    serde_json::from_value::<veoveo_hub_sdk::ontology::OntologyMetricLink>(
                        item["_meta"][EXTENSION_ID].clone(),
                    )
                    .ok()
                    .filter(|link| {
                        veoveo_hub_sdk::hub::HubToolName::parse(id)
                            .is_ok_and(|tool| link.validate(&tool).is_ok())
                    })
                } else {
                    None
                },
                concept: if job.surface == Surface::Tools {
                    serde_json::from_value::<veoveo_hub_sdk::ontology::OntologyConceptLink>(
                        item["_meta"][EXTENSION_ID].clone(),
                    )
                    .ok()
                    .filter(|link| {
                        veoveo_hub_sdk::hub::HubToolName::parse(id)
                            .is_ok_and(|tool| link.validate(&tool).is_ok())
                    })
                } else {
                    None
                },
                actions: if job.surface == Surface::Tools {
                    serde_json::from_value::<veoveo_hub_sdk::ontology::OntologyActionsLink>(
                        item["_meta"][EXTENSION_ID].clone(),
                    )
                    .ok()
                    .filter(|link| {
                        veoveo_hub_sdk::hub::HubToolName::parse(id)
                            .is_ok_and(|tool| link.validate(&tool).is_ok())
                    })
                } else {
                    None
                },
                relationships: if job.surface == Surface::Tools {
                    serde_json::from_value(item["_meta"][EXTENSION_ID].clone()).ok()
                } else {
                    None
                },
            })
        })
        .collect::<Result<Vec<_>, Refusal>>()?;
    if serde_json::to_vec(&summaries)
        .map_err(|_| Refusal::Unavailable)?
        .len()
        > MAX_SUMMARY_BYTES
    {
        return Err(Refusal::Unavailable);
    }
    Ok(summaries)
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum Event {
    Refresh,
    Renew,
    Alive,
    Reset {
        epoch: String,
        slots: usize,
        capabilities: Value,
        versions: Value,
    },
    Heartbeat {
        epoch: String,
    },
    Slot {
        epoch: String,
        slot: usize,
        revision: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        job: Option<Job>,
        surface: Surface,
        status: Status,
        items: Vec<Summary>,
        failures: Vec<HubDiscoveryFailure>,
    },
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum Status {
    Pending,
    Complete,
    Partial,
    Unavailable,
}

async fn emit(sender: &mpsc::Sender<Bytes>, event: Event) -> bool {
    let Ok(mut bytes) = serde_json::to_vec(&event) else {
        return false;
    };
    // Summaries are bounded by the list's descriptor and item limits. The
    // channel limits outstanding responses; it never stores full descriptors.
    if bytes.len() > MAX_BYTES {
        return false;
    }
    bytes.push(b'\n');
    tokio::time::timeout(Duration::from_secs(2), sender.send(Bytes::from(bytes)))
        .await
        .is_ok_and(|result| result.is_ok())
}

struct Slot {
    job: Job,
    revision: u64,
    disclosed: bool,
    running: bool,
    queued: bool,
    retry: Option<Instant>,
    renew_until: Option<Instant>,
    attempts: u32,
    last: Option<[u8; 48]>,
}

impl Slot {
    fn new(job: Job) -> Self {
        Self {
            job,
            revision: 0,
            disclosed: false,
            running: false,
            queued: true,
            retry: None,
            renew_until: None,
            attempts: 0,
            last: None,
        }
    }

    fn recheck(&mut self, epoch: &str, slot: usize, change: &Changed) -> Option<Event> {
        self.revision = self.revision.saturating_add(1);
        self.retry = None;
        // The old ticket is invalid even when we can keep the display.
        match change {
            Changed::Provider {
                reason: ProviderChange::Expired,
                ..
            } => {
                self.renew_until
                    .get_or_insert_with(|| Instant::now() + REFRESH);
            }
            Changed::Provider {
                reason: ProviderChange::Opened | ProviderChange::Listed(_),
                ..
            } => {}
            _ => self.renew_until = None,
        }
        if self.renew_until.is_some_and(|end| end > Instant::now()) {
            return None;
        }
        self.update(epoch, slot, Status::Pending, vec![], vec![])
    }

    fn expire_display(&mut self, epoch: &str, slot: usize, now: Instant) -> Option<Event> {
        if self.renew_until.is_some_and(|end| end <= now) {
            return self.update(epoch, slot, Status::Pending, vec![], vec![]);
        }
        None
    }

    fn update(
        &mut self,
        epoch: &str,
        slot: usize,
        status: Status,
        items: Vec<Summary>,
        failures: Vec<HubDiscoveryFailure>,
    ) -> Option<Event> {
        self.renew_until = None;
        let digest: [u8; 48] = Sha384::digest(
            serde_json::to_vec(&(status, &items, &failures)).expect("catalog summaries serialize"),
        )
        .into();
        if self.last == Some(digest) {
            return None;
        }
        self.disclosed |= !items.is_empty();
        self.last = Some(digest);
        Some(Event::Slot {
            epoch: epoch.to_owned(),
            slot,
            revision: self.revision,
            job: self.disclosed.then(|| self.job.clone()),
            surface: self.job.surface,
            status,
            items,
            failures,
        })
    }
}

type Work = BoxFuture<'static, (usize, u64, Result<Listed, Refusal>)>;

fn launch(
    slots: &mut [Slot],
    queue: &mut VecDeque<usize>,
    in_flight: &mut FuturesUnordered<Work>,
    run: impl Fn(usize, u64, Job) -> Work,
) {
    let mut busy = BTreeMap::<Target, usize>::new();
    let mut represented = BTreeSet::new();
    for slot in slots.iter().filter(|slot| slot.running) {
        if let Target::Provider { server, .. } = &slot.job.target {
            represented.insert(server.clone());
        }
        if slot.job.target != Target::Aggregate {
            *busy.entry(slot.job.target.clone()).or_default() += 1;
        }
    }
    // First give independent provider slugs a chance to answer. Remaining
    // capacity still belongs to the ordinary per-target queue, including
    // distinct runners of a slug already represented in the first pass.
    for first_pass in [true, false] {
        for _ in 0..queue.len() {
            if in_flight.len() >= MAX_IN_FLIGHT {
                return;
            }
            let Some(index) = queue.pop_front() else {
                break;
            };
            let slot = &mut slots[index];
            if slot.running
                || (slot.job.target != Target::Aggregate
                    && busy.get(&slot.job.target).copied().unwrap_or(0) >= 2)
                || (first_pass
                    && matches!(&slot.job.target,Target::Provider {server,..} if represented.contains(server)))
            {
                queue.push_back(index);
                continue;
            }
            slot.queued = false;
            slot.running = true;
            if let Target::Provider { server, .. } = &slot.job.target {
                represented.insert(server.clone());
            }
            *busy.entry(slot.job.target.clone()).or_default() += 1;
            let job = slot.job.clone();
            let revision = slot.revision;
            in_flight.push(run(index, revision, job));
        }
    }
}

fn enqueue(slot: &mut Slot, index: usize, queue: &mut VecDeque<usize>) {
    if !slot.queued {
        slot.queued = true;
        queue.push_back(index);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Catalog,
    Home,
}

fn home_notice(change: &Changed, jobs: &[Job]) -> Option<Event> {
    if !jobs
        .iter()
        .any(|job| job.surface == Surface::Resources && change.affects(job))
    {
        return None;
    }
    Some(match change {
        Changed::Provider {
            reason: ProviderChange::Expired,
            ..
        } => Event::Renew,
        _ => Event::Refresh,
    })
}

async fn run_stream(
    apps: AppsService,
    headers: HeaderMap,
    observation: RequestObservation,
    mut admitted: Admitted,
    sender: mpsc::Sender<Bytes>,
    mut changes: super::CompositionChanges,
    view: View,
) {
    let mut tick = tokio::time::interval(REFRESH);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    'epoch: loop {
        let (mut slots, initial): (Vec<_>, _) = match view {
            View::Home => (Vec::new(), Event::Refresh),
            View::Catalog => (
                admitted.plan.jobs.iter().cloned().map(Slot::new).collect(),
                Event::Reset {
                    epoch: admitted.plan.epoch.clone(),
                    slots: admitted.plan.jobs.len(),
                    capabilities: admitted.capabilities.clone(),
                    versions: admitted.versions.clone(),
                },
            ),
        };
        if !emit(&sender, initial).await {
            return;
        }
        let mut queue = (0..slots.len()).collect::<VecDeque<_>>();
        let mut in_flight = FuturesUnordered::new();
        loop {
            launch(
                &mut slots,
                &mut queue,
                &mut in_flight,
                |index, revision, job| {
                    let person = admitted.person.clone();
                    let epoch = admitted.plan.epoch.clone();
                    Box::pin(async move { (index, revision, list(&person, &epoch, &job).await) })
                },
            );
            let next_retry = slots
                .iter()
                .flat_map(|slot| [slot.retry, slot.renew_until])
                .flatten()
                .min()
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
            tokio::select! {
                biased;
                _ = sender.closed() => return,
                _ = changes.changed(&admitted.principal) => {
                    match admit(&apps, &headers, &observation).await {
                        // A tick or completed list may already have adopted this
                        // publication. Keep that epoch's active slots and watches.
                        Ok(current) if current.plan.epoch == admitted.plan.epoch => {
                            admitted.person = current.person;
                        }
                        Ok(current) => { admitted = current; continue 'epoch; }
                        Err(Refusal::Denied) => { emit(&sender, Event::Closed).await; return; }
                        Err(_) => return,
                    }
                }
                _ = tick.tick() => {
                    match admit(&apps, &headers, &observation).await {
                        Ok(current) if current.plan.epoch == admitted.plan.epoch => {
                            // Preserve the original notification receiver and its queued
                            // invalidations; only renew the caller credential.
                            admitted.person = current.person;
                        }
                        Ok(current) => { admitted = current; continue 'epoch; }
                        Err(Refusal::Denied) => { emit(&sender, Event::Closed).await; return; }
                        Err(_) => return,
                    }
                    let heartbeat = match view {
                        View::Home => Event::Alive,
                        View::Catalog => Event::Heartbeat {epoch: admitted.plan.epoch.clone()},
                    };
                    if !emit(&sender, heartbeat).await { return; }
                }
                _ = tokio::time::sleep_until(next_retry) => {
                    for (index, slot) in slots.iter_mut().enumerate() {
                        if let Some(event) = slot.expire_display(&admitted.plan.epoch, index, Instant::now())
                            && !emit(&sender, event).await { return; }
                        if slot.retry.is_some_and(|deadline| deadline <= Instant::now()) {
                            slot.retry = None;
                            enqueue(slot, index, &mut queue);
                        }
                    }
                }
                change = admitted.plan.changed(view == View::Catalog) => {
                    if view == View::Home {
                        if let Some(event) = home_notice(&change, &admitted.plan.jobs)
                            && !emit(&sender, event).await { return; }
                        continue;
                    }
                    for (index, slot) in slots.iter_mut().enumerate() {
                        if change.affects(&slot.job) {
                            if let Some(event) = slot.recheck(&admitted.plan.epoch, index, &change)
                                && !emit(&sender,event).await { return; }
                            enqueue(slot, index, &mut queue);
                        }
                    }
                }
                result = in_flight.next(), if !in_flight.is_empty() => {
                    let Some((index, revision, result)) = result else { continue };
                    if apps.catalog.snapshot().generation() != admitted.plan.generation {
                        match admit(&apps, &headers, &observation).await {
                            Ok(current) => { admitted = current; continue 'epoch; }
                            Err(Refusal::Denied) => { emit(&sender, Event::Closed).await; return; }
                            Err(_) => return,
                        }
                    }
                    let slot = &mut slots[index];
                    slot.running = false;
                    if slot.revision != revision { continue; }
                    let (status, items, failures, ttl) = match result {
                        Ok(listed) => match summarize(&admitted.plan, &slot.job, &listed) {
                            Ok(items) => {
                                let status = if listed.provisional { Status::Partial }
                                    else if listed.failures.is_empty() { Status::Complete }
                                    else if !items.is_empty() { Status::Partial }
                                    else if listed.failures.failures.iter().all(|failure| failure.code == HubDiscoveryFailureCode::DiscoveryPending) { Status::Pending }
                                    else { Status::Unavailable };
                                (status, items, listed.failures.failures, listed.ttl)
                            },
                            Err(_) => (Status::Unavailable, vec![], vec![], Duration::ZERO),
                        },
                        Err(Refusal::Denied) => { emit(&sender, Event::Closed).await; return; }
                        Err(_) => (Status::Unavailable, vec![], vec![], Duration::ZERO),
                    };
                    if status == Status::Complete {
                        slot.attempts = 0;
                        // Scoped skills with a zero lifetime are never treated as
                        // reusable. Other healthy watched surfaces need no polling.
                        if slot.job.surface == Surface::Skills {
                            slot.retry = Some(Instant::now() + if ttl.is_zero() { REFRESH } else { ttl.max(Duration::from_secs(1)) });
                        }
                    } else {
                        slot.attempts = slot.attempts.saturating_add(1);
                        slot.retry = Some(Instant::now() + Duration::from_secs(1u64 << slot.attempts.min(5)).min(MAX_RETRY));
                    }
                    if let Some(event) = slot.update(&admitted.plan.epoch, index, status, items, failures)
                        && !emit(&sender, event).await { return; }
                }
            }
        }
    }
}

pub(super) async fn stream(State(apps): State<AppsService>, request: Request) -> Response {
    open_stream(apps, request, View::Catalog).await
}

pub(super) async fn home_changes(State(apps): State<AppsService>, request: Request) -> Response {
    open_stream(apps, request, View::Home).await
}

async fn open_stream(apps: AppsService, request: Request, view: View) -> Response {
    let observation = match request_context(&apps, &request) {
        Ok(context) => context,
        Err(reason) => return refused(reason),
    };
    let headers = request.headers().clone();
    // Cover replacements while the initial caller selection is being admitted.
    let changes = super::CompositionChanges::new(&apps);
    let admitted = match admit(&apps, &headers, &observation).await {
        Ok(admitted) => admitted,
        Err(reason) => return refused(reason),
    };
    if axum::body::to_bytes(request.into_body(), 0).await.is_err() {
        return refused(Refusal::Invalid);
    }
    let (sender, receiver) = mpsc::channel(16);
    tokio::spawn(run_stream(
        apps,
        headers,
        observation,
        admitted,
        sender,
        changes,
        view,
    ));
    let body = Body::from_stream(ReceiverStream::new(receiver).map(Ok::<_, Infallible>));
    pages::private(
        ([(header::CONTENT_TYPE, "application/x-ndjson")], body).into_response(),
        POLICY,
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DetailRequest {
    epoch: String,
    job: Job,
    id: String,
    digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DescriptionRequest {
    epoch: String,
    job: Job,
    record: ResourceUri,
}

fn selected(admitted: &Admitted, epoch: &str, job: &Job) -> Result<(), Refusal> {
    if admitted.plan.epoch != epoch || !admitted.plan.jobs.contains(job) {
        return Err(Refusal::Changed);
    }
    Ok(())
}

async fn exact_list(admitted: &Admitted, job: &Job) -> Result<Listed, Refusal> {
    let listed = list(&admitted.person, &admitted.plan.epoch, job).await?;
    if !listed.failures.is_empty() {
        return Err(Refusal::Unavailable);
    }
    Ok(listed)
}

async fn current(
    apps: &AppsService,
    headers: &HeaderMap,
    observation: &RequestObservation,
    admitted: &mut Admitted,
    jobs: &[&Job],
) -> Result<(), Refusal> {
    let renewed = admit(apps, headers, observation).await?;
    for job in jobs {
        selected(&renewed, &admitted.plan.epoch, job)?;
    }
    if admitted.plan.invalidated(jobs) {
        return Err(Refusal::Changed);
    }
    Ok(())
}

fn exact_descriptor(listed: &Listed, input: &DetailRequest) -> Result<Value, Refusal> {
    let mut matches = listed
        .descriptors
        .iter()
        .filter(|item| item[input.job.identity_key()] == input.id);
    let descriptor = matches.next().ok_or(Refusal::Changed)?;
    if matches.next().is_some() || descriptor_digest(descriptor)? != input.digest {
        return Err(Refusal::Changed);
    }
    Ok(descriptor.clone())
}

async fn detail_value(
    apps: &AppsService,
    headers: &HeaderMap,
    observation: &RequestObservation,
    input: DetailRequest,
    mut admitted: Admitted,
) -> Result<Value, Refusal> {
    selected(&admitted, &input.epoch, &input.job)?;
    let listed = exact_list(&admitted, &input.job).await?;
    let descriptor = exact_descriptor(&listed, &input)?;
    current(apps, headers, observation, &mut admitted, &[&input.job]).await?;
    Ok(json!({"epoch":input.epoch,"descriptor":descriptor}))
}

pub(super) async fn detail(State(apps): State<AppsService>, request: Request) -> Response {
    let ReadInput {
        headers,
        observation,
        admitted,
        input,
    } = match read_input(&apps, request).await {
        Ok(input) => input,
        Err(reason) => return refused(reason),
    };
    data_response(detail_value(&apps, &headers, &observation, input, admitted).await)
}

async fn read_json(person: &PersonMcp, uri: &ResourceUri, mime: &str) -> Result<Value, Refusal> {
    let response = tokio::time::timeout(
        JOB_TIMEOUT,
        person.request(
            "resources/read",
            Map::from_iter([("uri".to_owned(), json!(uri))]),
            None,
        ),
    )
    .await
    .map_err(|_| Refusal::Unavailable)??;
    let Answer::Result(result) = response else {
        return Err(Refusal::Unavailable);
    };
    let [content] = result["contents"]
        .as_array()
        .ok_or(Refusal::Unavailable)?
        .as_slice()
    else {
        return Err(Refusal::Unavailable);
    };
    if content["uri"] != uri.as_str() || content["mimeType"] != mime {
        return Err(Refusal::Unavailable);
    }
    let text = content["text"]
        .as_str()
        .filter(|text| text.len() <= MAX_BYTES)
        .ok_or(Refusal::Unavailable)?;
    serde_json::from_str(text).map_err(|_| Refusal::Unavailable)
}

async fn contract_value(
    apps: &AppsService,
    headers: &HeaderMap,
    observation: &RequestObservation,
    input: DetailRequest,
    mut admitted: Admitted,
) -> Result<Value, Refusal> {
    selected(&admitted, &input.epoch, &input.job)?;
    if input.job.surface != Surface::Resources {
        return Err(Refusal::Invalid);
    }
    let listed = exact_list(&admitted, &input.job).await?;
    let descriptor = exact_descriptor(&listed, &input)?;
    if descriptor["mimeType"] != "application/json" {
        return Err(Refusal::Invalid);
    }
    let mut contracts = admitted
        .plan
        .contracts
        .iter()
        .filter(|contract| contract.matches(&input.job, &input.id));
    let contract = contracts.next().ok_or(Refusal::Invalid)?;
    if contracts.next().is_some() {
        return Err(Refusal::Invalid);
    }
    let uri = contract.uri.clone();
    let document = read_json(&admitted.person, &uri, "application/json").await?;
    let declaration: veoveo_hub_sdk::docs::ContractDeclaration =
        serde_json::from_value(document.clone()).map_err(|_| Refusal::Unavailable)?;
    if declaration.server() != &contract.server
        || declaration.contract() != veoveo_hub_sdk::docs::ContractId::HostedMcp
    {
        return Err(Refusal::Unavailable);
    }
    current(apps, headers, observation, &mut admitted, &[&input.job]).await?;
    Ok(json!({"epoch":input.epoch, "uri":uri, "declaration":document}))
}

pub(super) async fn contract(State(apps): State<AppsService>, request: Request) -> Response {
    let ReadInput {
        headers,
        observation,
        admitted,
        input,
    } = match read_input(&apps, request).await {
        Ok(input) => input,
        Err(reason) => return refused(reason),
    };
    data_response(contract_value(&apps, &headers, &observation, input, admitted).await)
}

async fn rhai_value(
    apps: &AppsService,
    headers: &HeaderMap,
    observation: &RequestObservation,
    input: DetailRequest,
    mut admitted: Admitted,
    source: Option<veoveo_hub_sdk::rhai::ScriptSource>,
) -> Result<Value, Refusal> {
    use veoveo_hub_sdk::{
        hub::HubToolName,
        rhai::{EXTENSION_ID as RHAI_EXTENSION, RhaiContext, RhaiToolLink},
    };
    selected(&admitted, &input.epoch, &input.job)?;
    if input.job.surface != Surface::Tools {
        return Err(Refusal::Invalid);
    }
    let listed = exact_list(&admitted, &input.job).await?;
    let descriptor = exact_descriptor(&listed, &input)?;
    let link: RhaiToolLink = serde_json::from_value(descriptor["_meta"][RHAI_EXTENSION].clone())
        .map_err(|_| Refusal::Invalid)?;
    let script = HubToolName::parse(&input.id).map_err(|_| Refusal::Invalid)?;
    let owner = script.projection().map_err(|_| Refusal::Invalid)?;
    let validator = link
        .validation_tool
        .projection()
        .map_err(|_| Refusal::Invalid)?;
    if owner.server != validator.server
        || owner.link != validator.link
        || script == link.validation_tool
        || listed
            .descriptors
            .iter()
            .filter(|tool| tool["name"] == link.validation_tool.as_str())
            .count()
            != 1
    {
        return Err(Refusal::Unavailable);
    }
    let target = Target::Provider {
        server: owner.server,
        link: owner.link,
    };
    if input.job.target != Target::Aggregate && input.job.target != target {
        return Err(Refusal::Invalid);
    }
    if !admitted
        .plan
        .contracts
        .iter()
        .any(|contract| contract.target == target && contract.owns_resource(&link.resource_uri))
    {
        return Err(Refusal::Invalid);
    }
    let resources_job = Job {
        target: if input.job.target == Target::Aggregate {
            Target::Aggregate
        } else {
            target
        },
        surface: Surface::Resources,
    };
    selected(&admitted, &input.epoch, &resources_job)?;
    let resources = exact_list(&admitted, &resources_job).await?;
    let mut matches = resources
        .descriptors
        .iter()
        .filter(|resource| resource["uri"] == link.resource_uri.as_str());
    if matches
        .next()
        .is_none_or(|resource| resource["mimeType"] != "application/json")
        || matches.next().is_some()
    {
        return Err(Refusal::Unavailable);
    }
    let document = read_json(&admitted.person, &link.resource_uri, "application/json").await?;
    let context: RhaiContext =
        serde_json::from_value(document.clone()).map_err(|_| Refusal::Unavailable)?;
    let app = linked_app(&input.job, &descriptor).and_then(|target| {
        let mut found = resources
            .descriptors
            .iter()
            .filter_map(|d| listed_app(&resources_job, d))
            .filter(|a| a.target == target);
        let first = found.next()?;
        found.next().is_none().then_some(first)
    });
    let source_inputs: Vec<_> = descriptor["inputSchema"]["properties"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(name, field)| {
            name.ends_with("Url")
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && field["type"] == "string"
        })
        .map(|(name, _)| name)
        .collect();
    let mut response = json!({"sourceInputs":source_inputs,"epoch":input.epoch,"uri":link.resource_uri,"validationTool":link.validation_tool,"context":document,"app":app});
    if let Some(source) = source {
        use veoveo_hub_sdk::rhai::{ScriptValidation, script_validation};
        let validator = listed
            .descriptors
            .iter()
            .find(|t| t["name"] == link.validation_tool.as_str())
            .ok_or(Refusal::Unavailable)?;
        if !validator_shape(validator) {
            return Err(Refusal::Invalid);
        }
        current(
            apps,
            headers,
            observation,
            &mut admitted,
            &[&input.job, &resources_job],
        )
        .await?;
        let checked: ScriptValidation = match source.check(&context) {
            Err(diagnostic) => script_validation(vec![diagnostic]).map_err(|_| Refusal::Invalid)?,
            Ok(()) => {
                let args = Map::from_iter([
                    ("name".into(), json!(link.validation_tool)),
                    ("arguments".into(), json!(source)),
                ]);
                let answer = tokio::time::timeout(
                    JOB_TIMEOUT,
                    admitted.person.catalog_request(
                        "tools/call",
                        args,
                        crate::mcp::catalog_view::CatalogRequest::Validate {
                            epoch: input.epoch.clone(),
                        },
                    ),
                )
                .await
                .map_err(|_| Refusal::Unavailable)??;
                let Answer::Result(mut result) = answer else {
                    return Err(Refusal::Unavailable);
                };
                if result["isError"] == true || !result["task"].is_null() {
                    return Err(Refusal::Unavailable);
                }
                serde_json::from_value(result["structuredContent"].take())
                    .map_err(|_| Refusal::Unavailable)?
            }
        };
        response = json!({"epoch":input.epoch, "validationTool":link.validation_tool,"validation":checked});
    }
    current(
        apps,
        headers,
        observation,
        &mut admitted,
        &[&input.job, &resources_job],
    )
    .await?;
    Ok(response)
}

fn validator_shape(tool: &Value) -> bool {
    let schema = &tool["inputSchema"];
    tool["annotations"]["readOnlyHint"] == true
        && tool["annotations"]["destructiveHint"] != true
        && tool["execution"]["taskSupport"]
            .as_str()
            .is_none_or(|s| s == "forbidden")
        && schema["type"] == "object"
        && schema["additionalProperties"] == false
        && schema["required"] == json!(["script"])
        && schema["properties"]["script"]["type"] == "string"
        && schema["properties"]["modules"]["type"] == "array"
        && schema["properties"]
            .as_object()
            .is_some_and(|p| p.len() == 2)
        && tool["outputSchema"]["properties"]["valid"]["type"] == "boolean"
        && tool["outputSchema"]["properties"]["diagnostics"]["type"] == "array"
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScriptCheck {
    selection: DetailRequest,
    source: veoveo_hub_sdk::rhai::ScriptSource,
}

pub(super) async fn validate_script(State(apps): State<AppsService>, request: Request) -> Response {
    match validate_request(&apps, request).await {
        Ok(value) => data_response(Ok(value)),
        Err(reason) => refused(reason),
    }
}

async fn validate_request(apps: &AppsService, request: Request) -> Result<Value, Refusal> {
    let observation = request_context(apps, &request)?;
    let headers = request.headers().clone();
    let admitted = admit(apps, &headers, &observation).await?;
    let bytes = axum::body::to_bytes(request.into_body(), 2 * 1024 * 1024)
        .await
        .map_err(|_| Refusal::Invalid)?;
    let check: ScriptCheck = serde_json::from_slice(&bytes).map_err(|_| Refusal::Invalid)?;
    rhai_value(
        apps,
        &headers,
        &observation,
        check.selection,
        admitted,
        Some(check.source),
    )
    .await
}

pub(super) async fn rhai(State(apps): State<AppsService>, request: Request) -> Response {
    let ReadInput {
        headers,
        observation,
        admitted,
        input,
    } = match read_input(&apps, request).await {
        Ok(input) => input,
        Err(reason) => return refused(reason),
    };
    data_response(rhai_value(&apps, &headers, &observation, input, admitted, None).await)
}

fn description_pair(
    listed: &Listed,
    record: &ResourceUri,
) -> Result<(ResourceUri, OntologyMarker), Refusal> {
    let mut descriptions = Vec::new();
    for item in &listed.descriptors {
        let Some(template) = item["uriTemplate"]
            .as_str()
            .and_then(|uri| ResourceTemplateUri::new(uri).ok())
        else {
            continue;
        };
        let Ok(marker) =
            serde_json::from_value::<OntologyMarker>(item["_meta"][EXTENSION_ID].clone())
        else {
            continue;
        };
        if marker.validate(&template).is_err() {
            continue;
        }
        let Ok(uri) = marker.description_uri(&template, record) else {
            continue;
        };
        let mut targets = listed
            .descriptors
            .iter()
            .filter(|target| target["uriTemplate"] == marker.description_template.as_str());
        if targets.next().is_none_or(|target| {
            target["mimeType"] != MIME_TYPE || !target["_meta"][EXTENSION_ID].is_null()
        }) || targets.next().is_some()
        {
            return Err(Refusal::Unavailable);
        }
        descriptions.push((uri, marker));
    }
    if descriptions.len() != 1 {
        return Err(Refusal::Invalid);
    }
    Ok(descriptions.remove(0))
}

fn description_content(
    result: &Value,
    uri: &ResourceUri,
    record: &ResourceUri,
    pair: &OntologyMarker,
) -> Result<Value, Refusal> {
    let marker: OntologyReadMarker = serde_json::from_value(result["_meta"][EXTENSION_ID].clone())
        .map_err(|_| Refusal::Unavailable)?;
    if marker != OntologyReadMarker::new()
        || result["ttlMs"] != 0
        || result["cacheScope"] != "private"
    {
        return Err(Refusal::Unavailable);
    }
    let [content] = result["contents"]
        .as_array()
        .ok_or(Refusal::Unavailable)?
        .as_slice()
    else {
        return Err(Refusal::Unavailable);
    };
    if content["uri"] != uri.as_str() || content["mimeType"] != MIME_TYPE {
        return Err(Refusal::Unavailable);
    }
    let text = content["text"].as_str().ok_or(Refusal::Unavailable)?;
    let document: Value = serde_json::from_str(text).map_err(|_| Refusal::Unavailable)?;
    let shape: OntologyDescription =
        serde_json::from_value(document.clone()).map_err(|_| Refusal::Unavailable)?;
    pair.check_description(&shape, record)
        .map_err(|_| Refusal::Unavailable)?;
    Ok(document)
}

async fn description_value(
    apps: &AppsService,
    headers: &HeaderMap,
    observation: &RequestObservation,
    input: DescriptionRequest,
    mut admitted: Admitted,
) -> Result<Value, Refusal> {
    selected(&admitted, &input.epoch, &input.job)?;
    if input.job.surface != Surface::ResourceTemplates {
        return Err(Refusal::Invalid);
    }
    let listed = exact_list(&admitted, &input.job).await?;
    let (uri, pair) = description_pair(&listed, &input.record)?;
    let result = tokio::time::timeout(
        JOB_TIMEOUT,
        admitted.person.request(
            "resources/read",
            Map::from_iter([("uri".to_owned(), json!(uri))]),
            None,
        ),
    )
    .await
    .map_err(|_| Refusal::Unavailable)??;
    let Answer::Result(result) = result else {
        return Err(Refusal::Unavailable);
    };
    let document = description_content(&result, &uri, &input.record, &pair)?;
    current(apps, headers, observation, &mut admitted, &[&input.job]).await?;
    Ok(
        json!({"epoch": input.epoch, "record":input.record, "descriptionUri":uri, "description":document}),
    )
}

pub(super) async fn description(State(apps): State<AppsService>, request: Request) -> Response {
    let ReadInput {
        headers,
        observation,
        admitted,
        input,
    } = match read_input(&apps, request).await {
        Ok(input) => input,
        Err(reason) => return refused(reason),
    };
    data_response(description_value(&apps, &headers, &observation, input, admitted).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(server: &str, surface: Surface) -> Job {
        Job {
            target: Target::Provider {
                server: server.parse().unwrap(),
                link: None,
            },
            surface,
        }
    }

    fn provider_change(reason: ProviderChange) -> Changed {
        Changed::Provider {
            server: "fixture".parse().unwrap(),
            link: None,
            reason,
        }
    }

    fn renewing_slot() -> (Slot, Vec<Summary>) {
        let mut slot = Slot::new(job("fixture", Surface::Tools));
        let summaries = vec![Summary {
            id: "fixture__read".into(),
            label: "Read".into(),
            description: "Current reading".into(),
            digest: "current".into(),
            ontology: None,
            contract: false,
            app: None,
            app_target: None,
            metadata_keys: vec![],
            metadata_keys_truncated: false,
            rhai: None,
            metric: None,
            concept: None,
            actions: None,
            relationships: None,
        }];
        assert!(
            slot.update("epoch", 0, Status::Complete, summaries.clone(), vec![])
                .is_some()
        );
        let before = slot.revision;
        assert!(
            slot.recheck("epoch", 0, &provider_change(ProviderChange::Expired))
                .is_none()
        );
        assert!(slot.revision > before);
        (slot, summaries)
    }

    #[test]
    fn scheduled_renewal_preserves_the_display_and_supersedes_old_work() {
        let (mut slot, summaries) = renewing_slot();
        let deadline = slot.renew_until.unwrap();
        for reason in [
            ProviderChange::Opened,
            ProviderChange::Listed(Surface::Tools),
            ProviderChange::Expired,
        ] {
            let previous = slot.revision;
            assert!(slot.recheck("epoch", 0, &provider_change(reason)).is_none());
            assert_eq!(slot.renew_until, Some(deadline));
            assert!(slot.revision > previous);
        }
        assert!(
            slot.update("epoch", 0, Status::Complete, summaries, vec![])
                .is_none()
        );
        assert!(slot.expire_display("epoch", 0, deadline).is_none());
    }

    #[test]
    fn renewal_cannot_hide_a_loss_change_timeout_or_empty_result() {
        for change in [
            Changed::All,
            provider_change(ProviderChange::Lost),
            Changed::Server {
                server: "fixture".parse().unwrap(),
                surface: Surface::Tools,
            },
        ] {
            let (mut slot, _) = renewing_slot();
            assert!(matches!(slot.recheck("epoch", 0, &change),
                Some(Event::Slot {status:Status::Pending, items, ..}) if items.is_empty()));
            assert!(slot.renew_until.is_none());
        }
        for status in [Status::Complete, Status::Unavailable] {
            let (mut slot, _) = renewing_slot();
            assert!(matches!(slot.update("epoch",0,status,vec![],vec![]),
                Some(Event::Slot {status: shown, items, ..}) if shown == status && items.is_empty()));
            assert!(slot.renew_until.is_none());
        }
        let (mut slot, summaries) = renewing_slot();
        let deadline = slot.renew_until.unwrap();
        assert!(matches!(slot.expire_display("epoch", 0, deadline),
            Some(Event::Slot {status:Status::Pending, items, ..}) if items.is_empty()));
        assert!(slot.renew_until.is_none());
        assert!(
            slot.update("epoch", 0, Status::Complete, summaries, vec![])
                .is_some()
        );
    }

    #[test]
    fn home_renews_only_for_scheduled_expiry_of_an_admitted_resource_watch() {
        let jobs = [
            job("fixture", Surface::Resources),
            job("elsewhere", Surface::Tools),
        ];
        let watch = |server: &str, reason| Changed::Provider {
            server: server.parse().unwrap(),
            link: None,
            reason,
        };
        assert!(matches!(
            home_notice(&watch("fixture", ProviderChange::Expired), &jobs),
            Some(Event::Renew)
        ));
        assert!(matches!(
            home_notice(&watch("fixture", ProviderChange::Lost), &jobs),
            Some(Event::Refresh)
        ));
        assert!(home_notice(&watch("elsewhere", ProviderChange::Expired), &jobs).is_none());
        assert!(home_notice(&watch("unselected", ProviderChange::Lost), &jobs).is_none());
        let list_change = Changed::Server {
            server: "fixture".parse().unwrap(),
            surface: Surface::Resources,
        };
        assert!(matches!(
            home_notice(&list_change, &jobs),
            Some(Event::Refresh)
        ));
        assert!(matches!(
            home_notice(&Changed::All, &jobs),
            Some(Event::Refresh)
        ));
    }

    fn listed(descriptors: Vec<Value>) -> Listed {
        Listed {
            descriptors,
            failures: HubDiscovery::default(),
            ttl: Duration::ZERO,
            provisional: false,
        }
    }

    #[test]
    fn validation_accepts_only_the_read_only_synchronous_script_contract() {
        let tool = json!({
            "annotations":{"readOnlyHint":true, "destructiveHint":false},
            "inputSchema":{"type":"object","additionalProperties":false, "required":["script"],
                "properties":{"script":{"type":"string"},"modules":{"type":"array"}}},
            "outputSchema":{"properties":{"valid":{"type":"boolean"},"diagnostics":{"type":"array"}}}
        });
        assert!(validator_shape(&tool));
        for (path, invalid) in [
            ("/annotations/readOnlyHint", json!(false)),
            ("/annotations/destructiveHint", json!(true)),
            ("/inputSchema/additionalProperties", json!(true)),
            ("/inputSchema/properties/script/type", json!("object")),
            ("/outputSchema/properties/valid/type", json!("string")),
        ] {
            let mut changed = tool.clone();
            *changed.pointer_mut(path).unwrap() = invalid;
            assert!(!validator_shape(&changed));
        }
        let mut task = tool.clone();
        task["execution"] = json!({"taskSupport":"optional"});
        assert!(!validator_shape(&task));
        let mut extra = tool;
        extra["inputSchema"]["properties"]["effect"] = json!({"type":"string"});
        assert!(!validator_shape(&extra));
    }

    #[test]
    fn app_navigation_uses_only_canonical_current_owner_references() {
        let resource = serde_json::to_value(veoveo_hub_sdk::apps::app_resource(
            "ui://fixture/board.html",
            "Fixture board",
        ))
        .unwrap();
        let resource_job = job("fixture", Surface::Resources);
        let app = listed_app(&resource_job, &resource).unwrap();
        assert_eq!(app.path, "/apps/fixture/board.html");
        assert!(listed_app(&job("other", Surface::Resources), &resource).is_none());
        let mut ordinary = resource.clone();
        ordinary["mimeType"] = json!("text/html");
        assert!(listed_app(&resource_job, &ordinary).is_none());
        let mut bad = resource.clone();
        bad["uri"] = json!("ui://fixture/../board.html");
        assert!(listed_app(&resource_job, &bad).is_none());

        let mut linked_job = job("fixture", Surface::Tools);
        linked_job.target = Target::Provider {
            server: "fixture".parse().unwrap(),
            link: Some("branch".parse().unwrap()),
        };
        let mut tool = json!({"name":"fixture__branch__resolve","inputSchema":{"type":"object"},"_meta":{"ui":{"resourceUri":"ui://fixture/board.html"}}});
        assert_eq!(linked_app(&linked_job, &tool), Some(app.target));
        assert!(linked_app(&job("other", Surface::Tools), &tool).is_none());
        tool["_meta"]["ui"]["resourceUri"] = json!("ui://other/board.html");
        assert!(linked_app(&linked_job, &tool).is_none());
        tool["_meta"]["ui"]["resourceUri"] = json!("https://example.test/app");
        assert!(linked_app(&linked_job, &tool).is_none());
    }

    #[tokio::test]
    async fn fair_scheduler_exposes_fast_surface_while_slow_provider_is_held() {
        let jobs = [
            job("slow-fixture", Surface::Tools),
            job("slow-fixture", Surface::Resources),
            job("slow-fixture", Surface::ResourceTemplates),
            job("fast-fixture", Surface::Tools),
        ];
        let mut slots: Vec<_> = jobs.into_iter().map(Slot::new).collect();
        let mut queue = (0..slots.len()).collect();
        let mut work = FuturesUnordered::new();
        let fast_descriptor = json!({"name":"fast-fixture__read","inputSchema":{"type":"object"},"outputSchema":{"type":"object"}});
        launch(&mut slots, &mut queue, &mut work, |index, revision, _| {
            let descriptor = fast_descriptor.clone();
            Box::pin(async move {
                if index != 3 {
                    std::future::pending::<()>().await;
                }
                (index, revision, Ok(listed(vec![descriptor])))
            })
        });
        assert_eq!(work.len(), 3);
        assert_eq!(queue, VecDeque::from([2]));
        let (index, revision, result) =
            tokio::time::timeout(Duration::from_millis(100), work.next())
                .await
                .unwrap()
                .unwrap();
        assert_eq!((index, revision), (3, 0));
        let result = result.unwrap();
        let request = DetailRequest {
            epoch: "fixture".into(),
            job: slots[index].job.clone(),
            id: "fast-fixture__read".into(),
            digest: descriptor_digest(&fast_descriptor).unwrap(),
        };
        assert_eq!(
            exact_descriptor(&result, &request).unwrap(),
            fast_descriptor
        );
        assert_eq!(work.len(), 2);
    }

    #[tokio::test]
    async fn independent_provider_gets_first_wave_capacity_after_many_linked_runners() {
        let mut jobs = (0..9)
            .map(|index| Job {
                target: Target::Provider {
                    server: "linked-fixture".parse().unwrap(),
                    link: Some(format!("link-{index}").parse().unwrap()),
                },
                surface: Surface::Tools,
            })
            .collect::<Vec<_>>();
        jobs.push(job("independent-fixture", Surface::Tools));
        let mut slots = jobs.into_iter().map(Slot::new).collect::<Vec<_>>();
        let mut in_flight = FuturesUnordered::new();
        let mut queue = VecDeque::from([0]);
        let descriptor =
            json!({"name":"independent-fixture__inspect","inputSchema":{"type":"object"}});
        let start = |index, revision, job: Job| {
            let descriptor = descriptor.clone();
            let future: Work = Box::pin(async move {
                if matches!(&job.target,Target::Provider{server,..} if server.as_str()=="linked-fixture")
                {
                    std::future::pending::<()>().await;
                }
                (index, revision, Ok(listed(vec![descriptor])))
            });
            future
        };
        // One link was already being discovered before the rest of the queue
        // became ready. Its slug is represented in the next first pass.
        launch(&mut slots, &mut queue, &mut in_flight, start);
        assert_eq!(in_flight.len(), 1);
        queue.extend(1..slots.len());
        launch(&mut slots, &mut queue, &mut in_flight, start);
        assert_eq!(in_flight.len(), MAX_IN_FLIGHT);
        assert_eq!(
            slots.iter().filter(|slot| slot.running).count(),
            MAX_IN_FLIGHT
        );
        assert_eq!(queue.len(), 2);
        let (index, revision, result) =
            tokio::time::timeout(Duration::from_millis(100), in_flight.next())
                .await
                .unwrap()
                .unwrap();
        assert_eq!((index, revision), (9, 0));
        let request = DetailRequest {
            epoch: "fixture".into(),
            job: slots[index].job.clone(),
            id: "independent-fixture__inspect".into(),
            digest: descriptor_digest(&descriptor).unwrap(),
        };
        assert_eq!(
            exact_descriptor(&result.unwrap(), &request).unwrap(),
            descriptor
        );
        assert_eq!(in_flight.len(), 7);
        slots[index].running = false;
        launch(&mut slots, &mut queue, &mut in_flight, start);
        assert_eq!(
            in_flight.len(),
            8,
            "all slots remain usable by distinct linked runners"
        );
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn lazy_detail_rejects_changed_or_ambiguous_descriptor() {
        let descriptor = json!({"name":"fixture__compute","inputSchema":{"type":"object"}});
        let input = DetailRequest {
            epoch: "fixture".into(),
            job: job("fixture", Surface::Tools),
            id: "fixture__compute".into(),
            digest: descriptor_digest(&descriptor).unwrap(),
        };
        let changed = json!({"name":"fixture__compute","inputSchema":{"type":"string"}});
        assert_eq!(
            exact_descriptor(&listed(vec![changed]), &input),
            Err(Refusal::Changed)
        );
        assert_eq!(
            exact_descriptor(&listed(vec![descriptor.clone(), descriptor]), &input),
            Err(Refusal::Changed)
        );
        assert!(
            Changed::Server {
                server: "fixture".parse().unwrap(),
                surface: Surface::Tools
            }
            .affects(&input.job)
        );
        assert!(
            !Changed::Server {
                server: "fixture".parse().unwrap(),
                surface: Surface::Resources
            }
            .affects(&input.job)
        );
    }

    #[test]
    fn catalog_description_checks_shape_on_current_tail_pair() {
        use veoveo_hub_sdk::ontology::{ShapePath, ShapeProperty, VocabularyIri, ontology_shape};
        let template = ResourceTemplateUri::new("fixture://records/{+path}").unwrap();
        let target = ResourceTemplateUri::new("fixture://descriptions/{+path}").unwrap();
        let term = |value| VocabularyIri::new(value).unwrap();
        let marker = OntologyMarker::new(&template, target.clone())
            .unwrap()
            .with_shape(
                ontology_shape(
                    term("https://schema.org/Thing"),
                    vec![ShapeProperty::new(
                        ShapePath::inverse(term("https://schema.org/hasPart")),
                        term("https://schema.org/CreativeWork"),
                    )],
                )
                .unwrap(),
            );
        let record = ResourceUri::new("fixture://records/a/b").unwrap();
        let listing = listed(vec![
            json!({"uriTemplate":template,"_meta":{(EXTENSION_ID):marker}}),
            json!({"uriTemplate":target,"mimeType":MIME_TYPE}),
        ]);
        let (uri, pair) = description_pair(&listing, &record).unwrap();
        assert_eq!(uri.as_str(), "fixture://descriptions/a/b");
        let reply = |document: Value| json!({"ttlMs":0,"cacheScope":"private","_meta":{(EXTENSION_ID):{"revision":1}},"contents":[{"uri":uri,"mimeType":MIME_TYPE,"text":document.to_string()}]});
        let document = json!({"@id":record,"@type":["https://schema.org/Thing"]});
        assert_eq!(
            description_content(&reply(document.clone()), &uri, &record, &pair).unwrap(),
            document
        );
        let mut wrong = document;
        wrong["@reverse"] = json!({"https://schema.org/hasPart":[{"@id":"fixture://records/other","@type":["https://schema.org/Person"]}]});
        assert_eq!(
            description_content(&reply(wrong), &uri, &record, &pair),
            Err(Refusal::Unavailable)
        );
    }

    #[test]
    fn ontology_requires_current_pair_and_exact_marked_subject() {
        let record = ResourceUri::new("fixture://records/one").unwrap();
        let template = ResourceTemplateUri::new("fixture://records/{id}").unwrap();
        let description = ResourceTemplateUri::new("fixture://records/{id}/description").unwrap();
        let marker = OntologyMarker::new(&template, description.clone()).unwrap();
        let source =
            json!({"uriTemplate":template, "name":"record","_meta":{(EXTENSION_ID):marker}});
        let target = json!({"uriTemplate":description,"name":"description","mimeType":MIME_TYPE});
        assert_eq!(
            description_pair(&listed(vec![source.clone()]), &record),
            Err(Refusal::Unavailable)
        );
        let (uri, pair) =
            description_pair(&listed(vec![source.clone(), target.clone()]), &record).unwrap();
        assert_eq!(uri.as_str(), "fixture://records/one/description");
        assert!(description_pair(&listed(vec![source.clone(), source, target]), &record).is_err());
        let document = json!({"@id":record,"@type":["https://schema.org/Thing"]});
        let result = json!({"ttlMs":0,"cacheScope":"private","_meta":{(EXTENSION_ID):{"revision":1}},"contents":[{
            "uri":uri,"mimeType":MIME_TYPE,"text":document.to_string()
        }]});
        assert_eq!(
            description_content(&result, &uri, &record, &pair).unwrap(),
            document
        );
        let mut wrong = result;
        wrong["ttlMs"] = json!(1);
        assert_eq!(
            description_content(&wrong, &uri, &record, &pair),
            Err(Refusal::Unavailable)
        );
    }
}
