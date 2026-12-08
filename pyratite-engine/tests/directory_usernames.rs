//! Usernames, addresses and identifiers across directories.
//!
//! ```sh
//! DATABASE_URL=postgres://pyratite_test@127.0.0.1:55444/postgres cargo test -p pyratite-engine --test directory_usernames -- --ignored
//! cargo test -p pyratite-engine --no-default-features --features sqlite --test directory_usernames
//! ```

#[path = "support/test_db.rs"]
mod test_db;

use diesel::{ExpressionMethods, QueryDsl, RunQueryDsl};
use diesel_migrations::MigrationHarness;
use pyratite_engine::db::ToDb;
use pyratite_engine::schema::address;
use pyratite_engine::{
    AuthError, AuthMethod, Engine, EngineConfig, Identity, MIGRATIONS, NamePolicy, Password,
    PepperConfig, Username,
};
use test_db::{count, exec};
use uuid::Uuid;

/// The migration whose rollback refuses once a retired address is reused.
#[cfg(feature = "postgres")]
const RETIRED_ADDRESS_REUSE: &str = "00000000000023";

struct Database {
    conn: test_db::Conn,
    engine: Engine,
    // Dropped last, after the engine's pool.
    _db: test_db::TestDb,
}

impl Database {
    async fn new() -> Self {
        let db = test_db::TestDb::new();
        let engine = Engine::new(EngineConfig {
            database_url: db.url().into(),
            pepper: PepperConfig {
                current_version: 1,
                peppers: [(1, "test-pepper".to_string().into())].into(),
            },
            session_ttl: std::time::Duration::from_secs(3600),
        })
        .await
        .unwrap();
        engine.run_migrations().await.unwrap();
        Self {
            conn: db.conn(),
            engine,
            _db: db,
        }
    }

    fn directory(&mut self, kind: &str, policy: &str) -> Uuid {
        let id = Uuid::now_v7();
        exec(&mut self.conn, &format!(
            "INSERT INTO pyratite.directory (id, kind, name_policy) VALUES ('{id}', '{kind}', '{policy}')"
        ));
        id
    }

    fn retire(&mut self, identity: &Identity) -> Uuid {
        let address = address_id(&mut self.conn, identity.id.into_uuid());
        exec(&mut self.conn, &format!(
            "UPDATE pyratite.address SET identity_id = NULL, state = 'retired' WHERE id = '{address}';
             DELETE FROM pyratite.identity WHERE id = '{}';", identity.id
        ));
        address
    }
}

fn address_id(conn: &mut test_db::Conn, identity_id: Uuid) -> Uuid {
    address::table
        .filter(address::identity_id.eq(identity_id.db()))
        .select(address::id)
        .get_result(conn)
        .unwrap()
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a Postgres role that can create databases via DATABASE_URL")]
async fn directory_uniqueness_reservations_and_lookup() {
    let mut db = Database::new().await;
    let default = db.engine.list_directories().await.unwrap()[0].id;
    let other = db.directory("managed", "slug");
    let alice = Username::new("Alice").unwrap();
    let first = db
        .engine
        .create_identity(default, &alice, "First")
        .await
        .unwrap();
    let second = db
        .engine
        .create_identity(other, &alice, "Second")
        .await
        .unwrap();
    assert_ne!(first.id, second.id);
    for identity in [first, second] {
        assert_eq!(
            db.engine
                .get_identity_by_username(identity.directory_id, &alice)
                .await
                .unwrap()
                .id,
            identity.id
        );
        assert_eq!(
            db.engine.get_identity(identity.id).await.unwrap().username,
            alice
        );
        assert!(matches!(
            db.engine
                .create_identity(identity.directory_id, &alice, "Duplicate")
                .await,
            Err(AuthError::UsernameTaken)
        ));
        // Session projections read usernames from the held address, too.
        let issued = db
            .engine
            .mint_session(identity.id, AuthMethod::External)
            .await
            .unwrap();
        let session = db.engine.verify_session(&issued.token).await.unwrap();
        assert_eq!(session.identity.username, alice);
        assert_eq!(session.identity.directory_id, identity.directory_id);
    }
    let admin = Username::new("ADMIN").unwrap();
    assert!(matches!(
        db.engine.create_identity(default, &admin, "Reserved").await,
        Err(AuthError::UsernameTaken)
    ));
    db.engine
        .create_identity(other, &admin, "Not reserved here")
        .await
        .unwrap();
    exec(&mut db.conn, &format!(
        "INSERT INTO pyratite.address (directory_id, local_part, state) VALUES ('{other}', 'custom-reservation', 'reserved'), ('{other}', 'role-address', 'active')"
    ));
    for name in ["custom-reservation", "role-address"] {
        let name = Username::new(name).unwrap();
        assert!(matches!(
            db.engine.create_identity(other, &name, "Blocked").await,
            Err(AuthError::UsernameTaken)
        ));
        assert!(matches!(
            db.engine.get_identity_by_username(other, &name).await,
            Err(AuthError::NotFound)
        ));
        db.engine
            .create_identity(default, &name, "Available here")
            .await
            .unwrap();
    }
    assert!(
        db.engine.single_directory_id().await.is_err(),
        "legacy APIs must not guess a directory"
    );
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a Postgres role that can create databases via DATABASE_URL")]
async fn policies_are_loaded_from_the_directory_and_dots_are_significant() {
    let mut db = Database::new().await;
    let default = db.engine.list_directories().await.unwrap()[0].id;
    let dotted = db.directory("managed", "dotted");
    for raw in ["a", "ab", "jane.doe", "-", "a--b", &"a".repeat(64)] {
        let name = Username::new(raw).unwrap();
        assert!(
            matches!(
                db.engine.create_identity(default, &name, raw).await,
                Err(AuthError::Validation(_))
            ),
            "{raw}"
        );
        let created = db.engine.create_identity(dotted, &name, raw).await.unwrap();
        assert_eq!(
            db.engine.get_identity(created.id).await.unwrap().username,
            name
        );
    }
    let plain = Username::new("janedoe").unwrap();
    let plain_identity = db
        .engine
        .create_identity(dotted, &plain, "Plain")
        .await
        .unwrap();
    let dot_identity = db
        .engine
        .get_identity_by_username(dotted, &Username::new("JANE.DOE").unwrap())
        .await
        .unwrap();
    assert_ne!(plain_identity.id, dot_identity.id);
    exec(&mut db.conn, &format!(
            "UPDATE pyratite.directory SET name_policy = 'slug' WHERE id = '{dotted}'"
        ));
    assert_eq!(
        db.engine
            .get_identity(dot_identity.id)
            .await
            .unwrap()
            .username
            .as_str(),
        "jane.doe",
        "policy changes must not invalidate existing names"
    );
    assert!(matches!(
        db.engine
            .create_identity(dotted, &Username::new("new.name").unwrap(), "New")
            .await,
        Err(AuthError::Validation(_))
    ));
    for name in ["alice", "bob-smith", "user123", "a1b", &"a".repeat(32)] {
        db.engine
            .create_identity(default, &NamePolicy::Slug.validate(name).unwrap(), name)
            .await
            .unwrap();
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a Postgres role that can create databases via DATABASE_URL")]
async fn retired_names_require_explicit_managed_reuse_and_keep_old_ids() {
    let mut db = Database::new().await;
    let default = db.engine.list_directories().await.unwrap()[0].id;
    let managed = db.directory("managed", "slug");
    let name = Username::new("retired-user").unwrap();
    for directory in [default, managed] {
        let original = db
            .engine
            .create_identity(directory, &name, "Original")
            .await
            .unwrap();
        let old_address = db.retire(&original);
        assert!(matches!(
            db.engine.create_identity(directory, &name, "Signup").await,
            Err(AuthError::UsernameTaken)
        ));
        assert!(matches!(
            db.engine.get_identity_by_username(directory, &name).await,
            Err(AuthError::NotFound)
        ));
        let reused = db
            .engine
            .reuse_retired_username(directory, &name, "Successor")
            .await;
        if directory == default {
            assert!(matches!(reused, Err(AuthError::Forbidden)));
        } else {
            let successor = reused.unwrap();
            assert_ne!(successor.id, original.id);
            assert_ne!(
                address_id(&mut db.conn, successor.id.into_uuid()),
                old_address
            );
            assert_eq!(
                db.engine
                    .get_identity_by_username(directory, &name)
                    .await
                    .unwrap()
                    .id,
                successor.id
            );
            assert!(matches!(
                db.engine
                    .reuse_retired_username(directory, &name, "Duplicate")
                    .await,
                Err(AuthError::UsernameTaken)
            ));
            // A second generation must keep both previous address IDs, too.
            let second_old = db.retire(&successor);
            let third = db
                .engine
                .reuse_retired_username(directory, &name, "Third")
                .await
                .unwrap();
            assert_ne!(address_id(&mut db.conn, third.id.into_uuid()), second_old);
        }
        assert_eq!(
            count(
                &mut db.conn,
                &format!(
                    "SELECT count(*) FROM pyratite.address WHERE id = '{old_address}' AND state = 'retired' AND identity_id IS NULL"
                )
            ),
            1
        );
    }
    let reserved = Username::new("reserved-name").unwrap();
    exec(&mut db.conn, &format!("INSERT INTO pyratite.address (directory_id, local_part, state) VALUES ('{managed}', 'reserved-name', 'reserved')"));
    assert!(matches!(
        db.engine
            .reuse_retired_username(managed, &reserved, "Blocked")
            .await,
        Err(AuthError::UsernameTaken)
    ));
    // Undo every later migration so that 23's rollback is the one tested.
    // SQLite has a single baseline migration, so no migration 23 to test.
    #[cfg(feature = "postgres")]
    {
        while db.conn.applied_migrations().unwrap()[0].to_string() != RETIRED_ADDRESS_REUSE {
            db.conn.revert_last_migration(MIGRATIONS).unwrap();
        }
        assert!(
            db.conn.revert_last_migration(MIGRATIONS).is_err(),
            "rollback must preserve reused historical rows"
        );
    }
    assert_eq!(
        count(
            &mut db.conn,
            "SELECT count(*) FROM pyratite.address WHERE state = 'retired'"
        ),
        3
    );
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a Postgres role that can create databases via DATABASE_URL")]
async fn creation_is_atomic_and_concurrent_duplicates_have_one_winner() {
    let mut db = Database::new().await;
    let directory = db.engine.list_directories().await.unwrap()[0].id;
    let name = Username::new("concurrent-user").unwrap();
    let (a, b) = tokio::join!(
        db.engine.create_identity(directory, &name, "First"),
        db.engine.create_identity(directory, &name, "Second"),
    );
    assert!(matches!(
        (&a, &b),
        (Ok(_), Err(AuthError::UsernameTaken)) | (Err(AuthError::UsernameTaken), Ok(_))
    ));
    assert_eq!(
        count(&mut db.conn, "SELECT count(*) FROM pyratite.identity"),
        1
    );
    // Make the address insert fail after the identity insert succeeded.
    #[cfg(feature = "postgres")]
    exec(&mut db.conn, "ALTER TABLE pyratite.address ADD CONSTRAINT test_failure CHECK (local_part <> 'test-failure')");
    #[cfg(feature = "sqlite")]
    exec(&mut db.conn, "CREATE TRIGGER test_failure BEFORE INSERT ON address
        WHEN NEW.local_part = 'test-failure' BEGIN SELECT RAISE(ABORT, 'test failure'); END");
    assert!(
        db.engine
            .create_identity(directory, &Username::new("test-failure").unwrap(), "Fails")
            .await
            .is_err()
    );
    assert_eq!(
        count(&mut db.conn, "SELECT count(*) FROM pyratite.identity"),
        1,
        "address failure must roll back the identity"
    );
    assert!(matches!(
        db.engine
            .create_identity(Uuid::now_v7(), &name, "Unknown directory")
            .await,
        Err(AuthError::NotFound)
    ));
    #[cfg(feature = "postgres")]
    exec(&mut db.conn, "ALTER TABLE pyratite.address DROP CONSTRAINT test_failure");
    #[cfg(feature = "sqlite")]
    exec(&mut db.conn, "DROP TRIGGER test_failure");
    db.conn.revert_last_migration(MIGRATIONS).unwrap();
    db.conn.run_pending_migrations(MIGRATIONS).unwrap();
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a Postgres role that can create databases via DATABASE_URL")]
async fn existing_password_login_and_sessions_use_the_address() {
    let db = Database::new().await;
    let directory = db.engine.list_directories().await.unwrap()[0].id;
    let name = Username::new("existing-user").unwrap();
    let identity = db
        .engine
        .create_identity(directory, &name, "Existing")
        .await
        .unwrap();
    let password = Password::new("Example-password-123!".to_string().into()).unwrap();
    db.engine
        .set_password(identity.id, &password)
        .await
        .unwrap();
    assert_eq!(
        db.engine
            .verify_login_password_in_directory(Some(directory), &name, &password)
            .await
            .unwrap()
            .0
            .id,
        identity.id
    );
    let issued = db
        .engine
        .mint_session(identity.id, AuthMethod::Password)
        .await
        .unwrap();
    assert_eq!(
        db.engine
            .verify_session(&issued.token)
            .await
            .unwrap()
            .identity
            .username,
        name
    );
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a Postgres role that can create databases via DATABASE_URL")]
async fn identifiers_route_only_verified_domains_and_explicit_bare_directories() {
    let mut db = Database::new().await;
    let open = db.engine.list_directories().await.unwrap()[0].id;
    let managed = db.directory("managed", "dotted");
    let pending = db.directory("managed", "slug");
    let name = Username::new("alice").unwrap();
    let public = db
        .engine
        .create_identity(open, &name, "Public Alice")
        .await
        .unwrap();
    let employee = db
        .engine
        .create_identity(managed, &name, "Employee Alice")
        .await
        .unwrap();
    db.engine
        .create_identity(pending, &name, "Pending Alice")
        .await
        .unwrap();
    db.engine
        .attach_domain(open, "public.test", true)
        .await
        .unwrap();
    db.engine
        .attach_domain(managed, "BÜCHER.test", true)
        .await
        .unwrap();
    db.engine
        .attach_domain(pending, "pending.test", false)
        .await
        .unwrap();
    for (input, bare, expected) in [
        ("ALICE", Some(open), &public),
        ("Alice", Some(managed), &employee),
        ("ALICE@PUBLIC.TEST", None, &public),
        ("alice@bücher.test", Some(open), &employee),
        ("ALICE@XN--BCHER-KVA.TEST", None, &employee),
    ] {
        let start = tokio::time::Instant::now();
        let resolved = db
            .engine
            .resolve_identifier(input, bare)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resolved.directory_id, expected.directory_id);
        assert_eq!(resolved.username, expected.username);
        assert_eq!(resolved.identity_id, expected.id);
        assert!(start.elapsed() >= std::time::Duration::from_millis(20));
    }
    // Every unresolved input gets the same neutral result, not a domain- or
    // reservation-specific error. Bare names are off even with one directory.
    for input in [
        "alice",
        "alice@unknown.test",
        "alice@pending.test",
        "unknown@public.test",
        "admin@public.test",
        "alice+tag@public.test",
        " alice@public.test",
        "alice@public.test ",
        "alice@public.test.",
        "alice@@public.test",
        "",
        "@public.test",
    ] {
        let start = tokio::time::Instant::now();
        assert_eq!(
            db.engine.resolve_identifier(input, None).await.unwrap(),
            None,
            "{input}"
        );
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(20),
            "{input}"
        );
    }
    // An explicit but nonexistent bare directory must not fall back to another.
    assert_eq!(
        db.engine
            .resolve_identifier("alice", Some(Uuid::now_v7()))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        db.engine
            .resolve_identifier("missing", Some(open))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        db.engine
            .resolve_identifier("admin", Some(open))
            .await
            .unwrap(),
        None
    );
    db.engine
        .assert_domain_verified(pending, "pending.test")
        .await
        .unwrap();
    assert!(
        db.engine
            .resolve_identifier("alice@pending.test", None)
            .await
            .unwrap()
            .is_some()
    );
    exec(&mut db.conn, &format!(
            "UPDATE pyratite.domain SET verified_at = NULL WHERE directory_id = '{pending}'"
        ));
    assert_eq!(
        db.engine
            .resolve_identifier("alice@pending.test", None)
            .await
            .unwrap(),
        None,
        "a previous verification must not be cached"
    );
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a Postgres role that can create databases via DATABASE_URL")]
async fn identifier_resolution_preserves_dots_and_ignores_unheld_and_retired_addresses() {
    let mut db = Database::new().await;
    let default = db.engine.list_directories().await.unwrap()[0].id;
    let managed = db.directory("managed", "dotted");
    // No implicit bare-name default, including on a fresh single-directory DB.
    db.engine
        .create_identity(default, &Username::new("alice").unwrap(), "Alice")
        .await
        .unwrap();
    assert_eq!(
        db.engine.resolve_identifier("alice", None).await.unwrap(),
        None
    );
    db.engine
        .attach_domain(managed, "company.test", true)
        .await
        .unwrap();
    let dotted = db
        .engine
        .create_identity(managed, &Username::new("jane.doe").unwrap(), "Dotted")
        .await
        .unwrap();
    let plain = db
        .engine
        .create_identity(managed, &Username::new("janedoe").unwrap(), "Plain")
        .await
        .unwrap();
    for (raw, id) in [
        ("JANE.DOE@COMPANY.TEST", dotted.id),
        ("janedoe@company.test", plain.id),
    ] {
        assert_eq!(
            db.engine
                .resolve_identifier(raw, None)
                .await
                .unwrap()
                .unwrap()
                .identity_id,
            id
        );
    }
    exec(&mut db.conn, &format!(
        "INSERT INTO pyratite.address (directory_id, local_part, state) VALUES
        ('{managed}', 'reserved', 'reserved'), ('{managed}', 'role', 'active'), ('{managed}', 'retired', 'retired')"
    ));
    for raw in [
        "reserved@company.test",
        "role@company.test",
        "retired@company.test",
    ] {
        assert_eq!(db.engine.resolve_identifier(raw, None).await.unwrap(), None);
    }
    let old_address = db.retire(&dotted);
    assert_eq!(
        db.engine
            .resolve_identifier("jane.doe@company.test", None)
            .await
            .unwrap(),
        None
    );
    let successor = db
        .engine
        .reuse_retired_username(managed, &Username::new("jane.doe").unwrap(), "Successor")
        .await
        .unwrap();
    assert_eq!(
        db.engine
            .resolve_identifier("jane.doe@company.test", None)
            .await
            .unwrap()
            .unwrap()
            .identity_id,
        successor.id
    );
    assert_ne!(
        old_address,
        address_id(&mut db.conn, successor.id.into_uuid())
    );
    // Existing names continue resolving if the creation policy later changes.
    exec(&mut db.conn, &format!(
            "UPDATE pyratite.directory SET name_policy = 'slug' WHERE id = '{managed}'"
        ));
    assert_eq!(
        db.engine
            .resolve_identifier("jane.doe@company.test", None)
            .await
            .unwrap()
            .unwrap()
            .identity_id,
        successor.id
    );
}
