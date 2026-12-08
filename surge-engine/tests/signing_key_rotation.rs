//! Signing-key rotation racing other rotations and lazy key creation.
//!
//! Runs in a scratch database: the keys it leaves are encrypted under this
//! test's pepper, which no other test could decrypt.
//!
//! DATABASE_URL=postgres://localhost/postgres cargo test -p surge-engine --test signing_key_rotation -- --ignored
// PostgreSQL only until the SQLite test harness lands (surge-xkl, phase 3).
#![cfg(feature = "postgres")]

use std::time::Duration;

use diesel::connection::SimpleConnection;
use diesel::{Connection, PgConnection};
use futures_util::future::join_all;
use surge_engine::{Engine, EngineConfig, PepperConfig};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires a Postgres role that can create databases via DATABASE_URL"]
async fn concurrent_rotations_and_signers_leave_exactly_one_active_key() {
    let base = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let name = format!("surge_key_rotation_{}", Uuid::now_v7().simple());
    let mut admin = PgConnection::establish(&base).unwrap();
    admin
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .unwrap();
    let mut url = url::Url::parse(&base).unwrap();
    url.set_path(&format!("/{name}"));

    let outcome = tokio::spawn(exercise(url.to_string())).await;

    admin
        .batch_execute(&format!("DROP DATABASE {name} WITH (FORCE)"))
        .unwrap();
    if let Err(error) = outcome {
        std::panic::resume_unwind(error.into_panic());
    }
}

async fn exercise(url: String) {
    let engine = Engine::new(EngineConfig {
        database_url: url.into(),
        pepper: PepperConfig {
            current_version: 1,
            peppers: [(1, "rotation-test-pepper".to_owned().into())].into(),
        },
        session_ttl: Duration::from_secs(3600),
    })
    .await
    .unwrap();
    engine.run_migrations().await.unwrap();
    engine.active_oauth_signing_key().await.unwrap();

    for _ in 0..20 {
        let rotations = (0..4).map(|_| {
            engine.rotate_oauth_signing_keys(Duration::ZERO, Duration::from_secs(3600))
        });
        let signers = (0..4).map(|_| engine.active_oauth_signing_key());
        let (rotated, signed) = tokio::join!(join_all(rotations), join_all(signers));
        for result in rotated {
            result.expect("a rotation must not collide with a rival or a signer");
        }
        for result in signed {
            result.expect("a signer must always find or create the active key");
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
