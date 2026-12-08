//! Signing-key rotation racing other rotations and lazy key creation.
//!
//! Runs in a scratch database: the keys it leaves are encrypted under this
//! test's pepper, which no other test could decrypt. On PostgreSQL the racers
//! meet at the key-row locks; on SQLite at `BEGIN IMMEDIATE`. Each racer is
//! its own task on a multi-threaded runtime, so they really overlap.
//!
//! ```sh
//! DATABASE_URL=postgres://localhost/postgres cargo test -p pyratite-engine --test signing_key_rotation -- --ignored
//! cargo test -p pyratite-engine --no-default-features --features sqlite --test signing_key_rotation
//! ```

#[path = "support/test_db.rs"]
mod test_db;

use std::sync::Arc;
use std::time::Duration;

use futures_util::future::join_all;
use pyratite_engine::{Engine, EngineConfig, PepperConfig};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(feature = "postgres", ignore = "requires a Postgres role that can create databases via DATABASE_URL")]
async fn concurrent_rotations_and_signers_leave_exactly_one_active_key() {
    let db = test_db::TestDb::new();
    let engine = Arc::new(
        Engine::new(EngineConfig {
            database_url: db.url().into(),
            pepper: PepperConfig {
                current_version: 1,
                peppers: [(1, "rotation-test-pepper".to_owned().into())].into(),
            },
            session_ttl: Duration::from_secs(3600),
        })
        .await
        .unwrap(),
    );
    engine.run_migrations().await.unwrap();
    engine.active_oauth_signing_key().await.unwrap();

    for _ in 0..20 {
        let rotations = (0..4).map(|_| {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move {
                engine
                    .rotate_oauth_signing_keys(Duration::ZERO, Duration::from_secs(3600))
                    .await
                    .map(|_| ())
            })
        });
        let signers = (0..4).map(|_| {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move { engine.active_oauth_signing_key().await.map(|_| ()) })
        });
        let (rotated, signed) = tokio::join!(join_all(rotations), join_all(signers));
        for result in rotated {
            result
                .unwrap()
                .expect("a rotation must not collide with a rival or a signer");
        }
        for result in signed {
            result
                .unwrap()
                .expect("a signer must always find or create the active key");
        }
        let active = engine
            .public_oauth_signing_keys()
            .await
            .unwrap()
            .into_iter()
            .filter(|key| key.retired_at.is_none())
            .count();
        assert_eq!(active, 1);
    }
}
