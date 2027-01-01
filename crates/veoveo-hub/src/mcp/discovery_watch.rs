//! Cache validity follows an authenticated catalog stream and the authority epoch.
use super::{HubMcp, discovery::DiscoveryCacheKey};
use crate::{
    AuthenticatedSubject,
    mcp_support::{mcp_internal, upstream_error},
};
use rmcp::{
    model::{ErrorData as McpError, ServerNotification, SubscriptionFilter},
    service::{Peer, RoleClient, RoleServer, Subscription},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{Mutex, OnceCell};
use tokio_util::sync::CancellationToken;
use veoveo_types::DeploymentId;

const MAX_WATCHES: usize = 256;
const OPEN_DEADLINE: Duration = Duration::from_secs(10);
const OPEN_RETRY: Duration = Duration::from_secs(5);
#[derive(Debug, Default)]
pub(super) struct DiscoveryWatches {
    watches: Mutex<BTreeMap<DiscoveryCacheKey, Arc<OnceCell<Watch>>>>,
    // None is the one opening attempt. A failed attempt retains its cooldown.
    provisional: Mutex<BTreeMap<DiscoveryCacheKey, Option<tokio::time::Instant>>>,
    /// Deployments whose discovered capabilities advertise no catalog change while they
    /// run, by catalog generation. Their discovery needs no watch.
    unchanging: std::sync::Mutex<BTreeSet<(u64, DeploymentId)>>,
}
impl DiscoveryWatches {
    pub(super) async fn begin_provisional(&self, key: &DiscoveryCacheKey) -> bool {
        let mut opening = self.provisional.lock().await;
        let now = tokio::time::Instant::now();
        if opening
            .keys()
            .any(|known| known.catalog_generation > key.catalog_generation)
        {
            return false;
        }
        opening.retain(|known, retry| {
            known.catalog_generation >= key.catalog_generation
                && retry.is_none_or(|deadline| deadline > now)
        });
        if opening.contains_key(key) || opening.len() >= MAX_WATCHES {
            return false;
        }
        opening.insert(key.clone(), None);
        true
    }

    pub(super) async fn finish_provisional(&self, key: &DiscoveryCacheKey, ready: bool) {
        let mut opening = self.provisional.lock().await;
        if ready {
            opening.remove(key);
        } else if let Some(retry) = opening.get_mut(key) {
            *retry = Some(tokio::time::Instant::now() + OPEN_RETRY);
        }
    }

    pub(super) fn unchanging(&self, generation: u64, deployment: DeploymentId) -> bool {
        self.unchanging
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&(generation, deployment))
    }
    /// Remember that `deployment` advertises no catalog change in `generation`, forgetting
    /// earlier generations.
    pub(super) fn learned_unchanging(&self, generation: u64, deployment: DeploymentId) {
        let mut unchanging = self
            .unchanging
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        unchanging.retain(|(known, _)| *known >= generation);
        unchanging.insert((generation, deployment));
    }
}
#[derive(Debug)]
struct Watch {
    cancelled: CancellationToken,
    /// The server advertises no change its filter asks for: nothing is watched.
    unchanging: bool,
}
impl Drop for Watch {
    fn drop(&mut self) {
        self.cancelled.cancel();
    }
}
/// Registration changes advance the catalog generation. An upstream that
/// advertises changes during its lifetime is watched for its registered
/// tools, resources and prompts, intersected with its discovered capabilities.
pub(super) fn catalog_change_filter(
    capabilities: &crate::registration::ServerCapabilities,
) -> SubscriptionFilter {
    let mut filter = SubscriptionFilter::new();
    if capabilities.tools {
        filter.tools_list_changed = Some(true);
    }
    if capabilities.resources {
        filter.resources_list_changed = Some(true);
    }
    if capabilities.prompts {
        filter.prompts_list_changed = Some(true);
    }
    filter
}

impl HubMcp {
    pub(super) async fn discovery_watch_active(&self, key: &DiscoveryCacheKey) -> bool {
        let snapshot = self.catalog.snapshot();
        if snapshot.generation() != key.catalog_generation
            || self.live_catalog.snapshot().generation() != key.catalog_generation
        {
            return false;
        }
        let Some(manifest) =
            snapshot
                .catalog()
                .keyed_server(&self.profile_id, &key.server, key.link.as_ref())
        else {
            return false;
        };
        let filter = catalog_change_filter(&manifest.capabilities);
        if filter.tools_list_changed.is_none()
            && filter.resources_list_changed.is_none()
            && filter.prompts_list_changed.is_none()
        {
            return true;
        }
        if self
            .discovery_watches
            .unchanging(key.catalog_generation, manifest.deployment)
        {
            return true;
        }
        self.discovery_watches
            .watches
            .lock()
            .await
            .get(key)
            .and_then(|cell| cell.get())
            .is_some_and(|watch| !watch.cancelled.is_cancelled())
    }
    pub(super) async fn ensure_discovery_watch(
        &self,
        key: &DiscoveryCacheKey,
        downstream: Peer<RoleServer>,
        subject: &AuthenticatedSubject,
    ) -> Result<(), McpError> {
        let snapshot = self.catalog.snapshot();
        if snapshot.generation() != key.catalog_generation
            || self.live_catalog.snapshot().generation() != key.catalog_generation
        {
            return Err(mcp_internal("catalog changed during discovery; retry"));
        }
        let manifest = snapshot
            .catalog()
            .keyed_server(&self.profile_id, &key.server, key.link.as_ref())
            .ok_or_else(|| mcp_internal("unknown catalog server"))?;
        // A runner's watch listens to that runner.
        let routed = self.at(manifest);
        let filter = catalog_change_filter(&manifest.capabilities);
        if filter.tools_list_changed.is_none()
            && filter.resources_list_changed.is_none()
            && filter.prompts_list_changed.is_none()
        {
            return Ok(());
        }
        if self
            .discovery_watches
            .unchanging(key.catalog_generation, manifest.deployment)
        {
            return Ok(());
        }
        let cell = {
            let mut watches = self.discovery_watches.watches.lock().await;
            // Publication may have advanced while this admitted request waited.
            if self.live_catalog.snapshot().generation() != key.catalog_generation {
                return Err(mcp_internal("catalog changed during discovery; retry"));
            }
            watches.retain(|watch_key, cell| {
                watch_key.catalog_generation == key.catalog_generation
                    && cell
                        .get()
                        .is_none_or(|watch| !watch.cancelled.is_cancelled())
            });
            if let Some(cell) = watches.get(key) {
                cell.clone()
            } else {
                if watches.len() >= MAX_WATCHES {
                    return Err(mcp_internal("catalog subscription capacity reached"));
                }
                let cell = Arc::new(OnceCell::new());
                watches.insert(key.clone(), cell.clone());
                cell
            }
        };
        let initialized = cell.get_or_try_init(|| async {
            let remaining = (subject.access_token.expires_at - chrono::Utc::now()).to_std()
                .map_err(|_| mcp_internal("catalog authority expired"))?;
            let deadline = tokio::time::Instant::now() + remaining;
            let mut generation = self.live_catalog.subscribe();
            // The watch outlives this request, so it opens on a task of its own: its
            // upstream client lifecycle does not run on the request's stack, which the
            // inbound request's handling already made deep. Dropping the request ends it.
            let opening = {
                let routed = routed.clone();
                let server = key.server.clone();
                let subject = subject.clone();
                let filter = filter.clone();
                let open = async move {
                    tokio::time::timeout(OPEN_DEADLINE, async {
                        let connection = routed.upstream(&server, downstream, &subject).await.map_err(super::http_response::RequestError::into_protocol)?;
                        // Ask only for the changes the server advertises.
                        let effective = connection
                            .peer
                            .peer_info()
                            .map(|info| filter.supported_by(&info.capabilities))
                            .unwrap_or_default();
                        if effective == SubscriptionFilter::new() {
                            return Ok::<_, McpError>((connection, None));
                        }
                        let subscription = open_catalog_subscription(&connection.peer, &effective).await?;
                        Ok((connection, Some(subscription)))
                    })
                    .await
                };
                // The opening is the request's upstream work, timed and audited with it.
                let observation = crate::request_observation::RequestObservation::current();
                AbortOnDrop(tokio::spawn(async move {
                    match observation {
                        Some(observation) => observation.scope(open).await,
                        None => open.await,
                    }
                }))
            };
            let (connection, subscription) = opening
                .await
                .map_err(|_| mcp_internal("catalog subscription open ended"))?
                .map_err(|_| mcp_internal("catalog subscription open deadline exceeded"))??;
            if *generation.borrow_and_update() != key.catalog_generation { return Err(mcp_internal("catalog changed while opening subscription")); }
            let Some(mut subscription) = subscription else {
                return Ok(Watch { cancelled: CancellationToken::new(), unchanging: true });
            };
            // A new stream cannot recover notifications from before registration.
            // Rebuild this key after the stream is listening, closing that gap.
            self.discovery.invalidate_cached_key(key).await;
            let cancelled = CancellationToken::new();
            let stop = cancelled.clone();
            let cache = Arc::downgrade(&self.discovery);
            let key = key.clone();
            tokio::spawn(async move {
                let _connection = connection;
                let mut renewal = false;
                loop {
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        _ = tokio::time::sleep_until(deadline) => { renewal = true; break; },
                        _ = generation.changed() => break,
                        next = subscription.next() => {
                            let Some(cache) = cache.upgrade() else { break; };
                            match next {
                                Ok(Some(ServerNotification::ToolListChangedNotification(_))) => cache.invalidate_tools(&key.server).await,
                                Ok(Some(ServerNotification::ResourceListChangedNotification(_))) => cache.invalidate_resource_surfaces(&key.server).await,
                                Ok(Some(ServerNotification::PromptListChangedNotification(_))) => cache.invalidate_prompts(&key.server).await,
                                Ok(Some(_)) => {},
                                Ok(None) | Err(_) => break,
                            }
                        }
                    }
                }
                if let Some(cache) = cache.upgrade() { cache.invalidate_key(&key, renewal).await; }
                stop.cancel();
            });
            Ok::<_,McpError>(Watch { cancelled, unchanging: false })
        }).await;
        if let Ok(watch) = &initialized
            && watch.unchanging
        {
            self.discovery_watches
                .learned_unchanging(key.catalog_generation, manifest.deployment);
            let mut watches = self.discovery_watches.watches.lock().await;
            if watches
                .get(key)
                .is_some_and(|current| Arc::ptr_eq(current, &cell))
            {
                watches.remove(key);
            }
            return Ok(());
        }
        if let Err(error) = initialized {
            let mut watches = self.discovery_watches.watches.lock().await;
            if watches
                .get(key)
                .is_some_and(|current| Arc::ptr_eq(current, &cell))
            {
                watches.remove(key);
            }
            return Err(error);
        }
        if initialized.unwrap().cancelled.is_cancelled() {
            return Err(mcp_internal("catalog subscription ended; retry"));
        }
        Ok(())
    }
}

pub(super) async fn open_catalog_subscription(
    peer: &Peer<RoleClient>,
    filter: &SubscriptionFilter,
) -> Result<Subscription, McpError> {
    let subscription = peer.listen(filter.clone()).await.map_err(upstream_error)?;
    if subscription.acknowledged() != filter {
        return Err(mcp_internal("upstream narrowed its catalog subscription"));
    }
    Ok(subscription)
}

#[cfg(test)]
mod tests;

/// A spawned task that is aborted when its handle is dropped before it finishes, so work
/// moved off a request's stack still ends with the request.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl<T> std::future::Future for AbortOnDrop<T> {
    type Output = Result<T, tokio::task::JoinError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.0).poll(context)
    }
}
