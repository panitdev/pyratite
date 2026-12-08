//! Concurrency on the SQLite backend, where `FOR UPDATE` / `FOR SHARE` /
//! `SKIP LOCKED` compile to nothing and every guarantee rests on
//! `BEGIN IMMEDIATE` serializing writers (see `db.rs` and
//! docs/design/sqlite.md, "Concurrency"). Each test runs on its own
//! temporary database file and needs no server:
//!
//! ```sh
//! cargo test -p pyratite-engine --no-default-features --features sqlite --test sqlite_concurrency
//! ```
#![cfg(feature = "sqlite")]

use std::sync::Arc;
use std::time::Duration;

use diesel::connection::SimpleConnection;
use diesel::{Connection, SqliteConnection};
use futures_util::future::join_all;
use pyratite_engine::{
    AuthError, Engine, EngineConfig, IssuedSession, Password, PepperConfig, RegisterRequest,
    Username, VerifiedLogin,
};
use uuid::Uuid;

/// A database file in the system temp directory, removed (with its WAL
/// files) when dropped.
struct TempDb(std::path::PathBuf);

impl TempDb {
    fn new() -> Self {
        let name = format!("pyratite-sqlite-concurrency-{}.db", Uuid::new_v4().simple());
        Self(std::env::temp_dir().join(name))
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut path = self.0.clone().into_os_string();
            path.push(suffix);
            let _ = std::fs::remove_file(path);
        }
    }
}

async fn engine(db: &TempDb) -> Engine {
    let engine = Engine::new(EngineConfig {
        database_url: format!("sqlite://{}", db.path()).into(),
        pepper: PepperConfig {
            current_version: 1,
            peppers: [(1, "concurrency-test-pepper".to_owned().into())].into(),
        },
        session_ttl: Duration::from_secs(3600),
    })
    .await
    .unwrap();
    engine.run_migrations().await.unwrap();
    engine
}

fn fresh_username() -> Username {
    Username::new(&Uuid::now_v7().simple().to_string()).unwrap()
}

/// A legacy (cookie) sign-in for a new identity.
async fn legacy_sign_in(engine: &Engine, directory: Uuid) -> Result<IssuedSession, AuthError> {
    engine
        .create_identity_and_session_in_directory(
            directory,
            RegisterRequest {
                username: fresh_username(),
                password: Password::new("concurrency test password".to_owned().into()).unwrap(),
                display_name: "Concurrency".to_owned(),
            },
        )
        .await
}

/// A multi-account sign-in that registers a new identity and opens a new
/// browser session for it.
async fn browser_sign_in(engine: &Engine, directory: Uuid) -> pyratite_engine::CompletedLogin {
    let flow = engine
        .create_browser_login_flow(None, false, None, None)
        .await
        .unwrap();
    let username = fresh_username();
    engine
        .identify_login_flow(
            &flow.id,
            &flow.csrf_token,
            username.as_str(),
            Some(directory),
        )
        .await
        .unwrap();
    engine
        .finish_login_flow(
            &flow.id,
            &flow.csrf_token,
            None,
            None,
            true,
            VerifiedLogin::Register(RegisterRequest {
                username,
                password: Password::new("concurrency test password".to_owned().into()).unwrap(),
                display_name: "Concurrency".to_owned(),
            }),
            "register",
            None,
        )
        .await
        .unwrap()
}

/// Runs each future as its own Tokio task and collects the outputs in order.
async fn spawn_all<F>(futures: impl IntoIterator<Item = F>) -> Vec<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let handles: Vec<_> = futures.into_iter().map(tokio::spawn).collect();
    join_all(handles)
        .await
        .into_iter()
        .map(|joined| joined.expect("task panicked"))
        .collect()
}

/// Rival rotations and lazy signers racing, as in `signing_key_rotation.rs`
/// for PostgreSQL. `rotate_after` is zero, so every rotation that finds the
/// active key rotates it: they must take turns and always leave one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_key_rotations_leave_exactly_one_active_key() {
    let db = TempDb::new();
    let engine = engine(&db).await;

    // The very first key is created lazily by racing signers.
    let first = join_all((0..8).map(|_| engine.active_oauth_signing_key())).await;
    let kids: std::collections::BTreeSet<_> =
        first.into_iter().map(|key| key.unwrap().kid).collect();
    assert_eq!(kids.len(), 1, "racing signers agreed on one first key");

    for _ in 0..10 {
        let rotations = (0..4)
            .map(|_| engine.rotate_oauth_signing_keys(Duration::ZERO, Duration::from_secs(3600)));
        let signers = (0..4).map(|_| engine.active_oauth_signing_key());
        let (rotated, signed) = tokio::join!(join_all(rotations), join_all(signers));
        for result in rotated {
            result.expect("a rotation must not collide with a rival or a signer");
        }
        for result in signed {
            result.expect("a signer must always find the active key");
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

/// Session sweeps (which on PostgreSQL skip locked browser rows) racing
/// sign-ins, logouts and revocations: nothing fails, nothing live is swept,
/// and every revoked session is swept exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_sweeps_alongside_sign_ins_lose_nothing() {
    let db = TempDb::new();
    let engine = engine(&db).await;
    let directory = engine.list_directories().await.unwrap()[0].id;

    // Each operation is its own task, as each request is in the server.
    let engine = Arc::new(engine);
    const EACH: usize = 6;
    let legacy: Vec<_> = spawn_all((0..EACH).map(|_| {
        let engine = engine.clone();
        async move { legacy_sign_in(&engine, directory).await.unwrap() }
    }))
    .await;
    let browsers = spawn_all((0..EACH).map(|_| {
        let engine = engine.clone();
        async move { browser_sign_in(&engine, directory).await }
    }))
    .await;
    let (doomed_legacy, kept_legacy) = legacy.split_at(EACH / 2);
    let (doomed_browsers, kept_browsers) = browsers.split_at(EACH / 2);

    let sweeps = spawn_all((0..6).map(|_| {
        let engine = engine.clone();
        async move { engine.gc_expired_sessions().await }
    }));
    let new_legacy = spawn_all((0..EACH).map(|_| {
        let engine = engine.clone();
        async move { legacy_sign_in(&engine, directory).await }
    }));
    let new_browsers = spawn_all((0..EACH).map(|_| {
        let engine = engine.clone();
        async move { browser_sign_in(&engine, directory).await }
    }));
    let revocations = spawn_all(doomed_legacy.iter().map(|s| {
        let (engine, token) = (engine.clone(), s.token.clone());
        async move { engine.revoke_session(&token).await }
    }));
    let logouts = spawn_all(doomed_browsers.iter().map(|b| {
        let engine = engine.clone();
        let token = b.browser_cookie.as_ref().unwrap().token.clone();
        async move { engine.logout_browser(&token).await }
    }));
    let (swept, new_legacy, new_browsers, revoked, logged_out) =
        tokio::join!(sweeps, new_legacy, new_browsers, revocations, logouts);

    let mut deleted = 0;
    for result in swept {
        deleted += result.expect("a sweep must not fail under concurrent writers");
    }
    for result in revoked.into_iter().chain(logged_out) {
        result.expect("revocation must not fail under a concurrent sweep");
    }
    deleted += engine.gc_expired_sessions().await.unwrap();
    assert_eq!(
        deleted as usize,
        doomed_legacy.len() + doomed_browsers.len(),
        "every revoked session is swept exactly once"
    );
    assert_eq!(engine.gc_expired_sessions().await.unwrap(), 0);

    let new_legacy: Vec<_> = new_legacy.into_iter().map(Result::unwrap).collect();
    for issued in kept_legacy.iter().chain(&new_legacy) {
        engine
            .verify_session(&issued.token)
            .await
            .expect("a live session survives the sweep");
    }
    for login in kept_browsers.iter().chain(&new_browsers) {
        let cookie = login.browser_cookie.as_ref().unwrap();
        let (account, session) = engine
            .resolve_browser_session(&cookie.token, None)
            .await
            .expect("a live browser session survives the sweep");
        assert_eq!(Some(account), login.account_id);
        assert_eq!(session.id, login.issued.session.id);
    }
    for issued in doomed_legacy {
        assert!(engine.verify_session(&issued.token).await.is_err());
    }
    for login in doomed_browsers {
        let cookie = login.browser_cookie.as_ref().unwrap();
        assert!(
            engine
                .resolve_browser_session(&cookie.token, None)
                .await
                .is_err()
        );
        assert!(engine.verify_session(&login.issued.token).await.is_err());
    }
}

/// Sixteen tasks at once, each its own Tokio task as each request is in the
/// server: eight sign in new identities (Argon2 hashing, then a write
/// transaction), enough to occupy every async worker, and eight loop over short writes, transactions and reads.
/// With `BEGIN IMMEDIATE`, `busy_timeout` and hashing kept off the async
/// workers, writers queue and `SQLITE_BUSY` ("database is locked") never
/// surfaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn moderate_parallel_load_never_surfaces_busy() {
    let db = TempDb::new();
    let engine = Arc::new(engine(&db).await);
    let directory = engine.list_directories().await.unwrap()[0].id;
    engine.active_oauth_signing_key().await.unwrap();

    let sign_ins = spawn_all((0..8).map(|_| {
        let engine = engine.clone();
        async move {
            for _ in 0..2 {
                let issued = legacy_sign_in(&engine, directory).await?;
                engine.verify_session(&issued.token).await?;
            }
            Ok::<_, AuthError>(())
        }
    }));
    let writers = spawn_all((0..8).map(|task| {
        let engine = engine.clone();
        async move {
            for round in 0..10 {
                let identity = engine
                    .create_identity(directory, &fresh_username(), "Load")
                    .await?;
                let issued = engine
                    .mint_session(identity.id, pyratite_engine::AuthMethod::Password)
                    .await?;
                engine.verify_session(&issued.token).await?;
                let flow = engine.create_login_flow(None).await?;
                engine.get_login_flow(&flow.id).await?;
                match (task + round) % 4 {
                    0 => engine.revoke_session(&issued.token).await?,
                    1 => {
                        engine.gc_expired_sessions().await?;
                    }
                    2 => {
                        engine
                            .rotate_oauth_signing_keys(
                                Duration::from_secs(3600),
                                Duration::from_secs(3600),
                            )
                            .await?;
                    }
                    _ => {
                        engine.revoke_all_sessions(identity.id).await?;
                    }
                }
            }
            Ok::<_, AuthError>(())
        }
    }));
    let (sign_ins, writers) = tokio::join!(sign_ins, writers);
    for result in sign_ins.into_iter().chain(writers) {
        result.expect("no operation may fail under moderate parallel load");
    }
}

/// A transaction cancelled while `BEGIN IMMEDIATE` waits for another writer
/// returns its connection to the pool while a blocking task still runs on
/// it. The next checkout must get a usable connection, not a panic from
/// diesel-async's recycle check (see `db::sqlite_recyclable`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_transaction_does_not_break_the_next_checkout() {
    let db = TempDb::new();
    let engine = engine(&db).await;
    let directory = engine.list_directories().await.unwrap()[0].id;

    let mut writer = SqliteConnection::establish(db.path()).unwrap();
    writer.batch_execute("BEGIN IMMEDIATE").unwrap();
    let cancelled = tokio::time::timeout(
        Duration::from_millis(200),
        engine.create_identity(directory, &fresh_username(), "Cancelled"),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "the write waited for the lock and was cancelled"
    );

    // Reads go through while the other writer still holds the lock.
    assert_eq!(engine.list_directories().await.unwrap().len(), 1);
    writer.batch_execute("ROLLBACK").unwrap();
    engine
        .create_identity(directory, &fresh_username(), "After")
        .await
        .expect("writes work once the lock is free");
}
