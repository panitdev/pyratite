//! The authorization server's signing keys, as a resource server caches them.
//!
//! The keys are fetched when there are none younger than the configured
//! lifetime, and when a token names a key the cached set does not have, which
//! is how a rotation shows up. Whatever tokens arrive:
//!
//! - one fetch runs at a time, and everyone who needs its result shares it;
//! - only a successful fetch replaces the cached keys, so until their lifetime
//!   ends they outlast an authorization server that cannot be reached;
//! - the lifetime is never extended. A key the authorization server no longer
//!   publishes stops being accepted within that time.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::watch;
use tokio::time::Instant;

pub(super) type Keys = Arc<Vec<Value>>;

/// The least time between two successful fetches made for an unknown `kid`.
/// Also the longest a rotated key can go unnoticed while fetches succeed.
const UNKNOWN_KID_INTERVAL: Duration = Duration::from_secs(30);

/// The wait after a failed fetch. It doubles with each further failure, up to
/// the maximum, which is short because it also delays recovery.
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// How often one lookup may wait for a fetch before it gives up. More than one
/// is needed only when it joined a fetch that did not answer its question.
const MAX_WAITS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum KeyError {
    /// The authorization server does not publish this key, as far as is known.
    Unknown,
    /// There are no current keys to look in.
    Unavailable,
}

/// How a fetch ended. `None` while it runs.
type Outcome = Option<Result<(Keys, Instant), ()>>;

pub(super) struct KeyCache {
    shared: Arc<Shared>,
}

struct Shared {
    client: reqwest::Client,
    issuer: String,
    ttl: Duration,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The last keys fetched, and when that fetch started.
    cached: Option<(Keys, Instant)>,
    in_flight: Option<watch::Receiver<Outcome>>,
    /// When the last successful fetch for an unknown `kid` started.
    unknown_kid_fetch: Option<Instant>,
    /// Fetches failed in a row, and when the next one may start.
    failures: u32,
    retry_at: Option<Instant>,
}

pub(super) fn has_kid(key: &Value, kid: &str) -> bool {
    key.get("kid").and_then(Value::as_str) == Some(kid)
}

fn contains(keys: &Keys, kid: &str) -> bool {
    keys.iter().any(|key| has_kid(key, kid))
}

impl KeyCache {
    pub(super) fn new(client: reqwest::Client, issuer: String, ttl: Duration) -> Self {
        Self {
            shared: Arc::new(Shared {
                client,
                issuer,
                ttl,
                state: Mutex::default(),
            }),
        }
    }

    /// The current keys, which include one named `kid`.
    pub(super) async fn containing(&self, kid: &str) -> Result<Keys, KeyError> {
        for _ in 0..MAX_WAITS {
            let (mut fetch, joined) = {
                let mut state = self.shared.lock();
                let current = state.current(self.shared.ttl);
                if let Some(keys) = &current
                    && contains(keys, kid)
                {
                    return Ok(Arc::clone(keys));
                }
                match state.running() {
                    Some(fetch) => (fetch, true),
                    None => {
                        let for_unknown_kid = current.is_some();
                        if !state.may_fetch(for_unknown_kid) {
                            return Err(state.miss(self.shared.ttl));
                        }
                        (self.start(&mut state, for_unknown_kid), false)
                    }
                }
            };

            let outcome = match fetch.wait_for(Option::is_some).await {
                Ok(outcome) => outcome.clone(),
                // The runtime the fetch ran on has shut down.
                Err(_) => None,
            };
            match outcome {
                // A waiter may resume long after the fetch completed.
                Some(Ok((_, started))) if self.shared.expired(started) => {
                    return Err(KeyError::Unavailable);
                }
                Some(Ok((keys, _))) if contains(&keys, kid) => return Ok(keys),
                // A fetch that was already running may have read the keys
                // before this one was published.
                Some(Ok(_)) if joined => continue,
                Some(Ok(_)) => return Err(KeyError::Unknown),
                Some(Err(())) => return Err(self.shared.lock().miss(self.shared.ttl)),
                None => continue,
            }
        }
        Err(KeyError::Unavailable)
    }

    /// Starts a fetch as a task of its own, so that it finishes, and answers
    /// everyone waiting, even if the request that needed it first goes away.
    fn start(&self, state: &mut State, for_unknown_kid: bool) -> watch::Receiver<Outcome> {
        let (sender, receiver) = watch::channel(None);
        state.in_flight = Some(receiver.clone());
        let shared = Arc::clone(&self.shared);
        tokio::spawn(async move {
            let result = shared.fetch().await;
            let mut state = shared.lock();
            state.in_flight = None;
            let outcome = match result {
                Ok((keys, started)) => {
                    let keys = Arc::new(keys);
                    state.cached = Some((Arc::clone(&keys), started));
                    state.failures = 0;
                    state.retry_at = None;
                    if for_unknown_kid {
                        state.unknown_kid_fetch = Some(started);
                    }
                    Ok((keys, started))
                }
                Err(e) => {
                    let backoff = backoff(state.failures);
                    state.failures = state.failures.saturating_add(1);
                    state.retry_at = Some(Instant::now() + backoff);
                    tracing::warn!(
                        error = %e,
                        retry_in = ?backoff,
                        "failed to fetch JWKS from the authorization server"
                    );
                    Err(())
                }
            };
            drop(state);
            sender.send_replace(Some(outcome));
        });
        receiver
    }
}

fn backoff(failures: u32) -> Duration {
    MIN_BACKOFF
        .saturating_mul(2u32.saturating_pow(failures))
        .min(MAX_BACKOFF)
}

impl State {
    fn current(&self, ttl: Duration) -> Option<Keys> {
        self.cached
            .as_ref()
            .filter(|(_, fetched_at)| fetched_at.elapsed() < ttl)
            .map(|(keys, _)| Arc::clone(keys))
    }

    /// The fetch under way, unless it ended without an outcome.
    fn running(&self) -> Option<watch::Receiver<Outcome>> {
        self.in_flight
            .clone()
            .filter(|fetch| fetch.has_changed().is_ok())
    }

    fn may_fetch(&self, for_unknown_kid: bool) -> bool {
        let now = Instant::now();
        let too_soon = for_unknown_kid
            && self
                .unknown_kid_fetch
                .is_some_and(|at| now.duration_since(at) < UNKNOWN_KID_INTERVAL);
        !too_soon && self.retry_at.is_none_or(|at| now >= at)
    }

    /// Why a key was not found, when no fetch can settle it now.
    fn miss(&self, ttl: Duration) -> KeyError {
        match self.current(ttl) {
            Some(_) => KeyError::Unknown,
            None => KeyError::Unavailable,
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    // Zero disables reuse but still allows callers to share a live fetch.
    fn expired(&self, started: Instant) -> bool {
        !self.ttl.is_zero() && started.elapsed() >= self.ttl
    }

    async fn fetch(&self) -> Result<(Vec<Value>, Instant), anyhow::Error> {
        // The metadata document is the indirection: the JWKS URI is read from
        // it rather than assumed, so the AS can move the path.
        let metadata = self
            .get(&format!(
                "{}/.well-known/oauth-authorization-server",
                self.issuer
            ))
            .await?;
        let jwks_uri = metadata
            .get("jwks_uri")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("authorization server metadata has no jwks_uri"))?;

        let started = Instant::now();
        let mut document = self.get(jwks_uri).await?;
        // Apply the same backoff as for other failed fetches.
        anyhow::ensure!(!self.expired(started), "JWKS expired during retrieval");
        match document.get_mut("keys").map(Value::take) {
            Some(Value::Array(keys)) => Ok((keys, started)),
            _ => anyhow::bail!("the JWKS document has no keys array"),
        }
    }

    async fn get(&self, url: &str) -> Result<Value, reqwest::Error> {
        self.client
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

    use axum::extract::State as AppState;
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::json;
    use tokio::sync::Semaphore;

    use super::*;

    const TTL: Duration = Duration::from_secs(300);

    /// An authorization server's key endpoint under the test's control.
    struct Upstream {
        issuer: String,
        document: Mutex<Value>,
        up: AtomicBool,
        fetches: AtomicUsize,
        metadata_delay: Mutex<Duration>,
        /// Each answer takes a permit.
        gate: Semaphore,
    }

    impl Upstream {
        async fn start() -> Arc<Self> {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream = Arc::new(Self {
                issuer: format!("http://{}", listener.local_addr().unwrap()),
                document: Mutex::default(),
                up: AtomicBool::new(true),
                fetches: AtomicUsize::new(0),
                metadata_delay: Mutex::default(),
                gate: Semaphore::new(1_000),
            });
            upstream.publish(&["old"]);
            let app = Router::new()
                .route(
                    "/.well-known/oauth-authorization-server",
                    get(|AppState(s): AppState<Arc<Self>>| async move {
                        let delay = *s.metadata_delay.lock().unwrap();
                        if !delay.is_zero() {
                            advance(delay).await;
                        }
                        Json(json!({ "jwks_uri": format!("{}/jwks", s.issuer) }))
                    }),
                )
                .route(
                    "/jwks",
                    get(|AppState(s): AppState<Arc<Self>>| async move {
                        s.fetches.fetch_add(1, SeqCst);
                        let document = s.document.lock().unwrap().clone();
                        s.gate.acquire().await.unwrap().forget();
                        if !s.up.load(SeqCst) {
                            return Err(StatusCode::BAD_GATEWAY);
                        }
                        Ok(Json(document))
                    }),
                )
                .with_state(Arc::clone(&upstream));
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            upstream
        }

        fn publish(&self, kids: &[&str]) {
            let keys: Vec<_> = kids.iter().map(|kid| json!({ "kid": kid })).collect();
            *self.document.lock().unwrap() = json!({ "keys": keys });
        }

        fn hold(&self) {
            self.gate.forget_permits(1_000);
        }

        fn release(&self) {
            self.gate.add_permits(1_000);
        }

        /// Waits until `count` fetches have arrived.
        async fn arrived(&self, count: usize) {
            while self.fetches.load(SeqCst) < count {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }

        fn cache(&self, ttl: Duration) -> Arc<KeyCache> {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap();
            Arc::new(KeyCache::new(client, self.issuer.clone(), ttl))
        }
    }

    /// Moves the clock without waiting. Keep simulated HTTP delays below the client timeout.
    async fn advance(by: Duration) {
        tokio::time::pause();
        tokio::time::advance(by).await;
        tokio::time::resume();
    }

    async fn lookup(cache: &KeyCache, kid: &str) -> Result<(), KeyError> {
        cache.containing(kid).await.map(|_| ())
    }

    fn spawn_lookup(
        cache: &Arc<KeyCache>,
        kid: &'static str,
    ) -> tokio::task::JoinHandle<Result<(), KeyError>> {
        let cache = Arc::clone(cache);
        tokio::spawn(async move { lookup(&cache, kid).await })
    }

    #[tokio::test]
    async fn cached_keys_outlast_failed_fetches_until_their_lifetime_ends() {
        let upstream = Upstream::start().await;
        let cache = upstream.cache(TTL);
        assert_eq!(lookup(&cache, "old").await, Ok(()));

        upstream.up.store(false, SeqCst);
        assert_eq!(lookup(&cache, "new").await, Err(KeyError::Unknown));
        assert_eq!(upstream.fetches.load(SeqCst), 2);
        assert_eq!(lookup(&cache, "old").await, Ok(()));
        advance(TTL - Duration::from_secs(2)).await;
        assert_eq!(lookup(&cache, "old").await, Ok(()));

        advance(Duration::from_secs(2)).await;
        assert_eq!(lookup(&cache, "old").await, Err(KeyError::Unavailable));
    }

    #[tokio::test]
    async fn a_document_without_keys_is_a_failed_fetch() {
        let upstream = Upstream::start().await;
        let cache = upstream.cache(TTL);
        assert_eq!(lookup(&cache, "old").await, Ok(()));
        for document in [json!({}), json!({ "keys": null }), json!([])] {
            *upstream.document.lock().unwrap() = document;
            assert_eq!(lookup(&cache, "new").await, Err(KeyError::Unknown));
            assert_eq!(lookup(&cache, "old").await, Ok(()));
            advance(MAX_BACKOFF).await;
        }
        assert_eq!(upstream.fetches.load(SeqCst), 4);
    }

    #[tokio::test]
    async fn a_removed_key_is_refused_once_the_lifetime_ends() {
        let upstream = Upstream::start().await;
        let cache = upstream.cache(TTL);
        assert_eq!(lookup(&cache, "old").await, Ok(()));
        upstream.publish(&["new"]);
        advance(TTL).await;
        assert_eq!(lookup(&cache, "old").await, Err(KeyError::Unknown));
        assert_eq!(lookup(&cache, "new").await, Ok(()));
        assert_eq!(upstream.fetches.load(SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_lookups_share_one_fetch() {
        let upstream = Upstream::start().await;
        let cache = upstream.cache(TTL);
        upstream.hold();
        let lookups: Vec<_> = (0..20).map(|_| spawn_lookup(&cache, "old")).collect();
        upstream.arrived(1).await;
        upstream.release();
        for lookup in lookups {
            assert_eq!(lookup.await.unwrap(), Ok(()));
        }
        assert_eq!(upstream.fetches.load(SeqCst), 1);

        upstream.publish(&["old", "new"]);
        upstream.hold();
        let lookups: Vec<_> = (0..20).map(|_| spawn_lookup(&cache, "new")).collect();
        upstream.arrived(2).await;
        // A key already in the cache does not wait for the fetch.
        assert_eq!(lookup(&cache, "old").await, Ok(()));
        upstream.release();
        for lookup in lookups {
            assert_eq!(lookup.await.unwrap(), Ok(()));
        }
        assert_eq!(upstream.fetches.load(SeqCst), 2);
    }

    #[tokio::test]
    async fn a_rotated_key_is_found_within_the_unknown_kid_interval() {
        let upstream = Upstream::start().await;
        let cache = upstream.cache(TTL);
        assert_eq!(lookup(&cache, "old").await, Ok(()));

        // The least favourable moment: an unknown `kid` has just been looked up.
        assert_eq!(lookup(&cache, "unknown").await, Err(KeyError::Unknown));
        upstream.publish(&["new", "old"]);
        assert_eq!(lookup(&cache, "new").await, Err(KeyError::Unknown));
        advance(UNKNOWN_KID_INTERVAL - Duration::from_secs(2)).await;
        for _ in 0..20 {
            assert_eq!(lookup(&cache, "unknown").await, Err(KeyError::Unknown));
        }
        assert_eq!(upstream.fetches.load(SeqCst), 2);

        advance(Duration::from_secs(2)).await;
        assert_eq!(lookup(&cache, "new").await, Ok(()));
        assert_eq!(upstream.fetches.load(SeqCst), 3);
    }

    #[tokio::test]
    async fn a_lookup_that_joined_an_older_fetch_looks_again() {
        let upstream = Upstream::start().await;
        let cache = upstream.cache(TTL);
        upstream.hold();
        let first = spawn_lookup(&cache, "old");
        upstream.arrived(1).await;
        upstream.publish(&["new", "old"]);
        let second = spawn_lookup(&cache, "new");
        tokio::task::yield_now().await;
        upstream.release();
        assert_eq!(first.await.unwrap(), Ok(()));
        assert_eq!(second.await.unwrap(), Ok(()));
        assert_eq!(upstream.fetches.load(SeqCst), 2);
    }

    #[tokio::test]
    async fn failed_fetches_back_off() {
        let upstream = Upstream::start().await;
        let cache = upstream.cache(TTL);
        upstream.up.store(false, SeqCst);

        for (fetches, wait) in [1, 2, 4, 5, 5].into_iter().enumerate() {
            for _ in 0..5 {
                assert_eq!(lookup(&cache, "old").await, Err(KeyError::Unavailable));
            }
            assert_eq!(upstream.fetches.load(SeqCst), fetches + 1);
            advance(Duration::from_secs(wait)).await;
        }

        upstream.up.store(true, SeqCst);
        assert_eq!(lookup(&cache, "old").await, Ok(()));

        // A success resets the wait, and a failure does not use up the
        // interval for unknown `kid`s.
        upstream.up.store(false, SeqCst);
        assert_eq!(lookup(&cache, "new").await, Err(KeyError::Unknown));
        upstream.up.store(true, SeqCst);
        upstream.publish(&["new", "old"]);
        advance(MIN_BACKOFF).await;
        assert_eq!(lookup(&cache, "new").await, Ok(()));
    }

    #[tokio::test]
    async fn a_fetch_outlives_the_lookup_that_started_it() {
        let upstream = Upstream::start().await;
        let cache = upstream.cache(TTL);
        upstream.hold();
        let first = spawn_lookup(&cache, "old");
        upstream.arrived(1).await;
        let second = spawn_lookup(&cache, "old");
        tokio::task::yield_now().await;
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        upstream.release();
        assert_eq!(second.await.unwrap(), Ok(()));
        assert_eq!(upstream.fetches.load(SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_fetch_lost_with_its_runtime_is_started_again() {
        let upstream = Upstream::start().await;
        let cache = upstream.cache(TTL);
        upstream.hold();
        let other = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let lost = Arc::clone(&cache);
        other.spawn(async move { lookup(&lost, "old").await });
        upstream.arrived(1).await;
        let waiting = spawn_lookup(&cache, "old");
        tokio::time::sleep(Duration::from_millis(20)).await;
        other.shutdown_background();
        upstream.arrived(2).await;
        upstream.release();
        assert_eq!(waiting.await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn a_delayed_jwks_response_expires_for_every_waiter() {
        let upstream = Upstream::start().await;
        let ttl = Duration::from_secs(3);
        let cache = upstream.cache(ttl);
        upstream.hold();
        let first = spawn_lookup(&cache, "old");
        upstream.arrived(1).await;
        let second = spawn_lookup(&cache, "old");
        tokio::task::yield_now().await;
        upstream.publish(&["new"]);
        advance(ttl).await;
        upstream.release();

        assert_eq!(first.await.unwrap(), Err(KeyError::Unavailable));
        assert_eq!(second.await.unwrap(), Err(KeyError::Unavailable));
        assert_eq!(upstream.fetches.load(SeqCst), 1);
        advance(MIN_BACKOFF).await;
        assert_eq!(lookup(&cache, "new").await, Ok(()));
    }

    #[tokio::test]
    async fn a_waiter_that_resumes_after_expiry_refuses_the_keys() {
        let upstream = Upstream::start().await;
        let cache = upstream.cache(TTL);
        upstream.hold();
        let mut waiting = std::pin::pin!(lookup(&cache, "old"));
        tokio::select! {
            result = &mut waiting => panic!("unexpected result: {result:?}"),
            _ = upstream.arrived(1) => {}
        }
        upstream.release();
        assert_eq!(lookup(&cache, "old").await, Ok(()));
        advance(TTL).await;
        assert_eq!(waiting.await, Err(KeyError::Unavailable));
    }

    #[tokio::test]
    async fn metadata_latency_does_not_age_the_keys() {
        let upstream = Upstream::start().await;
        let ttl = Duration::from_secs(3);
        let cache = upstream.cache(ttl);
        *upstream.metadata_delay.lock().unwrap() = ttl;
        assert_eq!(lookup(&cache, "old").await, Ok(()));
        assert_eq!(lookup(&cache, "old").await, Ok(()));
        assert_eq!(upstream.fetches.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn a_zero_lifetime_fetches_for_every_lookup() {
        let upstream = Upstream::start().await;
        let cache = upstream.cache(Duration::ZERO);
        for fetches in 1..=3 {
            assert_eq!(lookup(&cache, "old").await, Ok(()));
            assert_eq!(upstream.fetches.load(SeqCst), fetches);
        }
    }
}
