//! DATABASE_URL=postgres://surge_test@127.0.0.1:55444/postgres cargo test -p surge-engine --test directory_usernames -- --ignored
use diesel::connection::SimpleConnection;
use diesel::sql_types::{BigInt, Uuid as SqlUuid};
use diesel::{Connection, PgConnection, RunQueryDsl};
use diesel_migrations::MigrationHarness;
use surge_engine::{
    AuthError, AuthMethod, Engine, EngineConfig, Identity, MIGRATIONS, NamePolicy, Password,
    PepperConfig, Username,
};
use uuid::Uuid;

struct Database {
    admin: PgConnection,
    conn: PgConnection,
    name: String,
    engine: Engine,
}

impl Database {
    async fn new() -> Self {
        let base = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let mut admin = PgConnection::establish(&base).unwrap();
        let name = format!("surge_names_{}", Uuid::now_v7().simple());
        admin
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .unwrap();
        let mut url = url::Url::parse(&base).unwrap();
        url.set_path(&format!("/{name}"));
        let engine = Engine::new(EngineConfig {
            database_url: url.to_string().into(),
            pepper: PepperConfig {
                current_version: 1,
                peppers: [(1, "test-pepper".to_string().into())].into(),
            },
            session_ttl: std::time::Duration::from_secs(3600),
        })
        .await
        .unwrap();
        engine.run_migrations().await.unwrap();
        let conn = PgConnection::establish(url.as_str()).unwrap();
        Self {
            admin,
            conn,
            name,
            engine,
        }
    }

    fn directory(&mut self, kind: &str, policy: &str) -> Uuid {
        let id = Uuid::now_v7();
        self.conn.batch_execute(&format!(
            "INSERT INTO surge.directory (id, kind, name_policy) VALUES ('{id}', '{kind}', '{policy}')"
        )).unwrap();
        id
    }

    fn retire(&mut self, identity: &Identity) -> Uuid {
        let address = address_id(&mut self.conn, identity.id.into_uuid());
        self.conn
            .batch_execute(&format!(
            "UPDATE surge.address SET identity_id = NULL, state = 'retired' WHERE id = '{address}';
             DELETE FROM surge.identity WHERE id = '{}';", identity.id
        ))
            .unwrap();
        address
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        self.admin
            .batch_execute(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
            .unwrap();
    }
}

#[derive(diesel::QueryableByName)]
struct Id {
    #[diesel(sql_type = SqlUuid)]
    id: Uuid,
}
#[derive(diesel::QueryableByName)]
struct Count {
    #[diesel(sql_type = BigInt)]
    count: i64,
}

fn address_id(conn: &mut PgConnection, identity_id: Uuid) -> Uuid {
    diesel::sql_query("SELECT id FROM surge.address WHERE identity_id = $1")
        .bind::<SqlUuid, _>(identity_id)
        .get_result::<Id>(conn)
        .unwrap()
        .id
}

fn count(conn: &mut PgConnection, sql: &str) -> i64 {
    diesel::sql_query(sql)
        .get_result::<Count>(conn)
        .unwrap()
        .count
}

#[tokio::test]
#[ignore = "requires a Postgres role that can create databases via DATABASE_URL"]
async fn directory_uniqueness_reservations_and_lookup() {
    let mut db = Database::new().await;
    let default = db.engine.single_directory_id().await.unwrap();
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
    db.conn.batch_execute(&format!(
        "INSERT INTO surge.address (directory_id, local_part, state) VALUES ('{other}', 'custom-reservation', 'reserved'), ('{other}', 'role-address', 'active')"
    )).unwrap();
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
#[ignore = "requires a Postgres role that can create databases via DATABASE_URL"]
async fn policies_are_loaded_from_the_directory_and_dots_are_significant() {
    let mut db = Database::new().await;
    let default = db.engine.single_directory_id().await.unwrap();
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
    db.conn
        .batch_execute(&format!(
            "UPDATE surge.directory SET name_policy = 'slug' WHERE id = '{dotted}'"
        ))
        .unwrap();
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
#[ignore = "requires a Postgres role that can create databases via DATABASE_URL"]
async fn retired_names_require_explicit_managed_reuse_and_keep_old_ids() {
    let mut db = Database::new().await;
    let default = db.engine.single_directory_id().await.unwrap();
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
                    "SELECT count(*) FROM surge.address WHERE id = '{old_address}' AND state = 'retired' AND identity_id IS NULL"
                )
            ),
            1
        );
    }
    let reserved = Username::new("reserved-name").unwrap();
    db.conn.batch_execute(&format!("INSERT INTO surge.address (directory_id, local_part, state) VALUES ('{managed}', 'reserved-name', 'reserved')")).unwrap();
    assert!(matches!(
        db.engine
            .reuse_retired_username(managed, &reserved, "Blocked")
            .await,
        Err(AuthError::UsernameTaken)
    ));
    assert!(
        db.conn.revert_last_migration(MIGRATIONS).is_err(),
        "rollback must preserve reused historical rows"
    );
    assert_eq!(
        count(
            &mut db.conn,
            "SELECT count(*) FROM surge.address WHERE state = 'retired'"
        ),
        3
    );
}

#[tokio::test]
#[ignore = "requires a Postgres role that can create databases via DATABASE_URL"]
async fn creation_is_atomic_and_concurrent_duplicates_have_one_winner() {
    let mut db = Database::new().await;
    let directory = db.engine.single_directory_id().await.unwrap();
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
        count(&mut db.conn, "SELECT count(*) FROM surge.identity"),
        1
    );
    db.conn.batch_execute("ALTER TABLE surge.address ADD CONSTRAINT test_failure CHECK (local_part <> 'test-failure')").unwrap();
    assert!(
        db.engine
            .create_identity(directory, &Username::new("test-failure").unwrap(), "Fails")
            .await
            .is_err()
    );
    assert_eq!(
        count(&mut db.conn, "SELECT count(*) FROM surge.identity"),
        1,
        "address failure must roll back the identity"
    );
    assert!(matches!(
        db.engine
            .create_identity(Uuid::now_v7(), &name, "Unknown directory")
            .await,
        Err(AuthError::NotFound)
    ));
    db.conn
        .batch_execute("ALTER TABLE surge.address DROP CONSTRAINT test_failure")
        .unwrap();
    db.conn.revert_last_migration(MIGRATIONS).unwrap();
    db.conn.run_pending_migrations(MIGRATIONS).unwrap();
}

#[tokio::test]
#[ignore = "requires a Postgres role that can create databases via DATABASE_URL"]
async fn existing_password_login_and_sessions_use_the_address() {
    let db = Database::new().await;
    let directory = db.engine.single_directory_id().await.unwrap();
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
            .verify_credential(&name, &password)
            .await
            .unwrap()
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
