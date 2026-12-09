//! Engines started at once against one empty database migrate it exactly
//! once: the others wait for the lock and then find nothing pending.
//!
//! ```sh
//! DATABASE_URL=postgres://localhost/postgres \
//!   cargo test -p pyratite-engine --test migration_concurrency -- --ignored
//! cargo test -p pyratite-engine --no-default-features --features sqlite --test migration_concurrency
//! ```

#[path = "support/test_db.rs"]
mod test_db;

use diesel_migrations::MigrationHarness;
use pyratite_engine::{Engine, EngineConfig, MIGRATIONS, PepperConfig};

const STARTS: usize = 6;

async fn engine(url: String) -> Engine {
    Engine::new(EngineConfig {
        database_url: url.into(),
        pepper: PepperConfig {
            current_version: 1,
            peppers: [(1, "test-pepper".to_string().into())].into(),
        },
        session_ttl: std::time::Duration::from_secs(3600),
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(feature = "postgres", ignore = "requires a Postgres role that can create databases via DATABASE_URL")]
async fn concurrent_starts_migrate_once() {
    let db = test_db::TestDb::new();
    let mut starts = tokio::task::JoinSet::new();
    for _ in 0..STARTS {
        let engine = engine(db.url()).await;
        starts.spawn(async move { engine.run_migrations().await });
    }
    while let Some(started) = starts.join_next().await {
        started.unwrap().expect("every concurrent start succeeds");
    }

    // A start that raced another would have failed above, on a duplicate
    // migration row or an object that already exists.
    let mut conn = db.conn();
    assert!(!conn.has_pending_migration(MIGRATIONS).unwrap());
    assert_eq!(
        test_db::count(&mut conn, "SELECT count(*) FROM __diesel_schema_migrations"),
        conn.applied_migrations().unwrap().len() as i64,
    );
}

/// The migration runner also works under a current-thread runtime, the
/// default for `#[tokio::main(flavor = "current_thread")]` apps and tests.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a Postgres role that can create databases via DATABASE_URL")]
async fn migrates_on_a_current_thread_runtime() {
    let db = test_db::TestDb::new();
    engine(db.url()).await.run_migrations().await.unwrap();
    assert!(!db.conn().has_pending_migration(MIGRATIONS).unwrap());
}
