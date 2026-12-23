use chrono::{DateTime, Utc};
#[cfg(feature = "postgres")]
use diesel::prelude::*;
#[cfg(feature = "postgres")]
use diesel_async::RunQueryDsl;

use crate::Engine;
#[cfg(feature = "postgres")]
use crate::schema::rate_limit_window;
use crate::types::AuthError;

/// Result of bumping a windowed counter. Callers derive a retry-after from
/// `window - (now - window_start)`; this module has no opinion on windows,
/// thresholds, or what the key means.
pub struct WindowCount {
    pub count: u32,
    pub window_start: DateTime<Utc>,
}

/// Start of the fixed window containing `now`.
///
/// Built from the whole-second epoch value rather than by subtracting an
/// offset from `now`, which would carry `now`'s sub-second fraction into
/// the result. That matters: `window_start` is half of the upsert's
/// conflict target, so a fractional one is unique per call and every bump
/// inserts a fresh row with `count = 1` — counters that never accumulate
/// and limits that never trip.
fn bucket_start(now: DateTime<Utc>, window_secs: i64) -> DateTime<Utc> {
    let secs = now.timestamp();
    DateTime::from_timestamp(secs - secs.rem_euclid(window_secs), 0).unwrap_or(now)
}

fn window_end(window_start: DateTime<Utc>, window_secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(window_start.timestamp().saturating_add(window_secs), 0)
        .unwrap_or(DateTime::<Utc>::MAX_UTC)
}

// Group by expiry so a request can evict whole old windows without
// scanning active keys, even when no maintenance task is running.
#[cfg(feature = "sqlite")]
#[derive(Default)]
pub(super) struct MemoryCounters {
    windows: std::collections::BTreeMap<DateTime<Utc>, std::collections::HashMap<String, u32>>,
}

#[cfg(feature = "sqlite")]
impl MemoryCounters {
    fn expire(&mut self, now: DateTime<Utc>) -> u64 {
        let mut removed = 0;
        while self
            .windows
            .first_key_value()
            .is_some_and(|(end, _)| *end <= now)
        {
            removed += self.windows.pop_first().unwrap().1.len() as u64;
        }
        removed
    }
}

impl Engine {
    /// Bump-and-count an opaque key within a fixed window. Knows nothing
    /// about IPs, actions, or thresholds — the caller composes the key
    /// (e.g. `scope|action|ip` / `scope|action|username`) and owns the
    /// verdict. This is the seam perimeter rate limiters sit behind.
    pub async fn bump_and_count(
        &self,
        key: &str,
        window: std::time::Duration,
    ) -> Result<WindowCount, AuthError> {
        self.bump_at(key, window, Utc::now()).await
    }

    async fn bump_at(
        &self,
        key: &str,
        window: std::time::Duration,
        now: DateTime<Utc>,
    ) -> Result<WindowCount, AuthError> {
        let window_secs = window.as_secs().clamp(1, i64::MAX as u64) as i64;
        let window_start = bucket_start(now, window_secs);

        let expires_at = window_end(window_start, window_secs);

        #[cfg(feature = "sqlite")]
        let count = {
            let mut counters = self.counters.lock().unwrap();
            counters.expire(now);
            let count = counters
                .windows
                .entry(expires_at)
                .or_default()
                .entry(key.to_owned())
                .or_default();
            *count = count.saturating_add(1);
            *count
        };

        #[cfg(feature = "postgres")]
        let count = diesel::insert_into(rate_limit_window::table)
            .values((
                rate_limit_window::key.eq(key),
                rate_limit_window::window_start.eq(window_start),
                rate_limit_window::count.eq(1),
                rate_limit_window::expires_at.eq(expires_at),
            ))
            .on_conflict((rate_limit_window::key, rate_limit_window::window_start))
            .do_update()
            .set((
                rate_limit_window::count.eq(rate_limit_window::count + 1),
                rate_limit_window::expires_at.eq(expires_at),
            ))
            .returning(rate_limit_window::count)
            .get_result::<i32>(&mut self.conn().await?)
            .await? as u32;

        Ok(WindowCount {
            count,
            window_start,
        })
    }

    /// Take back one earlier [`Engine::bump_and_count`] of `key`, whose
    /// result named `window_start`. Does nothing once that window's counter
    /// is gone, and never takes a counter below zero.
    pub async fn refund_count(
        &self,
        key: &str,
        window: std::time::Duration,
        window_start: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        #[cfg(feature = "sqlite")]
        {
            let window_secs = window.as_secs().clamp(1, i64::MAX as u64) as i64;
            let expires_at = window_end(window_start, window_secs);
            let mut counters = self.counters.lock().unwrap();
            if let Some(count) = counters
                .windows
                .get_mut(&expires_at)
                .and_then(|keys| keys.get_mut(key))
            {
                *count = count.saturating_sub(1);
            }
        }
        #[cfg(feature = "postgres")]
        {
            // The start alone identifies the row.
            let _ = window;
            diesel::update(
                rate_limit_window::table
                    .find((key, window_start))
                    .filter(rate_limit_window::count.gt(0)),
            )
            .set(rate_limit_window::count.eq(rate_limit_window::count - 1))
            .execute(&mut self.conn().await?)
            .await?;
        }
        Ok(())
    }

    /// Remove counters whose fixed window has ended.
    pub async fn gc_expired_rate_limits(&self) -> Result<u64, AuthError> {
        self.gc_at(Utc::now()).await
    }

    async fn gc_at(&self, now: DateTime<Utc>) -> Result<u64, AuthError> {
        #[cfg(feature = "postgres")]
        {
            Ok(diesel::delete(
                rate_limit_window::table.filter(rate_limit_window::expires_at.le(now)),
            )
            .execute(&mut self.conn().await?)
            .await? as u64)
        }
        #[cfg(feature = "sqlite")]
        {
            Ok(self.counters.lock().unwrap().expire(now))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A realistic `Utc::now()` — never a whole second.
    fn at(secs: i64, nanos: u32) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, nanos).unwrap()
    }

    #[test]
    fn window_start_buckets_are_stable_within_a_window() {
        let t1 = at(1_700_000_005, 123_456_789);
        let t2 = at(1_700_000_035, 987_654_321);
        assert_eq!(bucket_start(t1, 60), bucket_start(t2, 60));
    }

    #[test]
    fn window_start_buckets_differ_across_a_window() {
        let t1 = at(1_700_000_005, 123_456_789);
        let t2 = at(1_700_000_065, 123_456_789);
        assert_ne!(bucket_start(t1, 60), bucket_start(t2, 60));
    }

    /// The bucket is half of the upsert's conflict target. Any sub-second
    /// component makes it unique per call, so every bump inserts its own
    /// row with `count = 1` and no limit ever trips.
    #[test]
    fn window_start_has_no_sub_second_component() {
        let bucket = bucket_start(at(1_700_000_005, 123_456_789), 60);
        assert_eq!(bucket.timestamp_subsec_nanos(), 0);
        assert_eq!(bucket, at(1_699_999_980, 0));
    }

    #[test]
    fn window_start_is_stable_for_two_calls_a_moment_apart() {
        let window_secs = 900;
        let first = bucket_start(at(1_700_000_123, 1), window_secs);
        let second = bucket_start(at(1_700_000_123, 999_999_999), window_secs);
        assert_eq!(first, second);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[cfg_attr(
        feature = "postgres",
        ignore = "requires PostgreSQL with CREATE DATABASE"
    )]
    async fn counters_are_atomic_and_expire_at_each_window_end() {
        use std::time::Duration;
        let db = crate::test_db::TestDb::new();
        let engine = std::sync::Arc::new(
            Engine::new(crate::EngineConfig {
                database_url: db.url().into(),
                pepper: crate::PepperConfig {
                    current_version: 1,
                    peppers: [(1, "test-pepper".to_owned().into())].into(),
                },
                session_ttl: Duration::from_secs(3600),
            })
            .await
            .unwrap(),
        );
        engine.run_migrations().await.unwrap();
        let minute = Duration::from_secs(60);
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..12 {
            let engine = engine.clone();
            tasks.spawn(async move {
                engine
                    .bump_at("short", minute, at(119, 1))
                    .await
                    .unwrap()
                    .count
            });
        }
        let mut counts = Vec::new();
        while let Some(count) = tasks.join_next().await {
            counts.push(count.unwrap());
        }
        counts.sort();
        assert_eq!(counts, (1..=12).collect::<Vec<_>>());
        let long = Duration::from_secs(900);
        engine.bump_at("long", long, at(119, 2)).await.unwrap();
        assert_eq!(engine.gc_at(at(119, 999_999_000)).await.unwrap(), 0);
        assert_eq!(engine.gc_at(at(120, 0)).await.unwrap(), 1);
        assert_eq!(engine.gc_at(at(120, 0)).await.unwrap(), 0);
        assert_eq!(
            engine
                .bump_at("short", minute, at(120, 0))
                .await
                .unwrap()
                .count,
            1
        );
        assert_eq!(
            engine
                .bump_at("long", long, at(120, 0))
                .await
                .unwrap()
                .count,
            2
        );
        assert_eq!(engine.gc_at(at(900, 0)).await.unwrap(), 2);

        // A refund takes back one count, in the window it was made in.
        let bump = async |secs| engine.bump_at("refund", minute, at(secs, 0)).await.unwrap();
        let start = bump(1021).await.window_start;
        assert_eq!(bump(1022).await.count, 2);
        engine.refund_count("refund", minute, start).await.unwrap();
        assert_eq!(bump(1023).await.count, 2);
        for _ in 0..5 {
            engine.refund_count("refund", minute, start).await.unwrap();
        }
        assert_eq!(bump(1024).await.count, 1, "never below zero");
        assert_eq!(bump(1081).await.count, 1);
        engine.refund_count("refund", minute, start).await.unwrap();
        assert_eq!(bump(1082).await.count, 2, "not into a later window");
    }
}
