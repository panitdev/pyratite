//! Migration 22 data preservation, constraints and rollback.
//! Run with a Postgres role allowed to create scratch databases:
//! DATABASE_URL=postgres://localhost/postgres cargo test -p pyratite-engine --test directories_migration -- --ignored
// PostgreSQL only: it tests an upgrade between PostgreSQL migrations. SQLite
// starts from one baseline (migrations/sqlite) and has no such history.
#![cfg(feature = "postgres")]

use diesel::connection::SimpleConnection;
use diesel::sql_types::Bool;
use diesel::{Connection, PgConnection, QueryableByName, RunQueryDsl};
use diesel_migrations::MigrationHarness;
use pyratite_engine::MIGRATIONS;
use uuid::Uuid;

const DEFAULT_DIRECTORY: &str = "00000000-0000-0000-0000-000000000001";
const OTHER_DIRECTORY: &str = "00000000-0000-0000-0000-000000000002";
const ALICE: &str = "00000000-0000-0000-0000-0000000000a1";
const BOB: &str = "00000000-0000-0000-0000-0000000000b1";

#[derive(QueryableByName)]
struct Assertion {
    #[diesel(sql_type = Bool)]
    ok: bool,
}

fn assert_sql(conn: &mut PgConnection, expression: &str) {
    assert!(
        diesel::sql_query(format!("SELECT ({expression}) AS ok"))
            .get_result::<Assertion>(conn)
            .unwrap()
            .ok,
        "{expression}"
    );
}

fn scratch(test: impl FnOnce(&mut PgConnection)) {
    let base = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let name = format!("surge_directories_{}", Uuid::now_v7().simple());
    let mut admin = PgConnection::establish(&base).unwrap();
    admin
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .unwrap();
    let mut url = url::Url::parse(&base).unwrap();
    url.set_path(&format!("/{name}"));
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut conn = PgConnection::establish(url.as_str()).unwrap();
        loop {
            let pending = conn.pending_migrations(MIGRATIONS).unwrap();
            let next = pending.first().expect("migration 21 missing");
            let version = next.name().version().to_string();
            conn.run_migration(next).unwrap();
            if version == "00000000000021" {
                break;
            }
        }
        test(&mut conn);
    }));
    admin
        .batch_execute(&format!("DROP DATABASE {name} WITH (FORCE)"))
        .unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

fn migrate(conn: &mut PgConnection) {
    let pending = conn.pending_migrations(MIGRATIONS).unwrap();
    let next = pending.first().unwrap();
    assert_eq!(next.name().version().to_string(), "00000000000022");
    conn.run_migration(next).unwrap();
}

fn seed(conn: &mut PgConnection) {
    conn.batch_execute(&format!(
        r#"INSERT INTO surge.identity (id, username, display_name, avatar_url, state, created_at, updated_at)
         VALUES ('{ALICE}', 'Alice', 'Alice Example', 'https://example.test/alice.png', 'active', now(), now()),
                ('{BOB}', 'bob-smith', 'Bob Example', NULL, 'disabled', now(), now());
         INSERT INTO surge.credential_password (identity_id, hash, updated_at)
         VALUES ('{ALICE}', 'preserved-hash', now());
         INSERT INTO surge.session (id, token_hash, identity_id, authenticated_via, issued_at, expires_at)
         VALUES (gen_random_uuid(), sha256('session'::bytea), '{ALICE}', '["password"]', now(), now() + interval '1 day');
         INSERT INTO surge.identity_link (provider, subject, identity_id, verified_at)
         VALUES ('email', 'contact@example.test', '{BOB}', now());
         CREATE TEMP TABLE original_identities AS SELECT to_jsonb(i) AS data FROM surge.identity AS i;"#
    )).unwrap();
}

fn assert_seeded(conn: &mut PgConnection) {
    assert_sql(
        conn,
        &format!(
        "(SELECT count(*) = 1 FROM surge.directory
          WHERE id = '{DEFAULT_DIRECTORY}' AND kind = 'open'
            AND signup_policy = 'self_service' AND name_policy = 'slug' AND primary_domain IS NULL)"
    ),
    );
    assert_sql(conn, "NOT EXISTS (SELECT FROM surge.domain)");
    assert_sql(conn, "NOT EXISTS (SELECT FROM surge.directory_role)");
    assert_sql(
        conn,
        "(SELECT count(*) = 25 FROM surge.address WHERE state = 'reserved' AND identity_id IS NULL)",
    );
    assert_sql(
        conn,
        "NOT EXISTS (SELECT FROM information_schema.columns WHERE table_schema = 'surge' AND table_name = 'identity' AND column_name = 'username')",
    );
    // Check every migrated reservation independently of username syntax.
    for name in [
        "abuse",
        "admin",
        "administrator",
        "autoconfig",
        "autodiscover",
        "ftp",
        "hostmaster",
        "info",
        "mailer-daemon",
        "marketing",
        "no-reply",
        "noc",
        "noreply",
        "postmaster",
        "root",
        "sales",
        "security",
        "spam",
        "support",
        "surge",
        "sysadmin",
        "usenet",
        "uucp",
        "webmaster",
        "www",
    ] {
        assert_sql(
            conn,
            &format!(
                "EXISTS (SELECT FROM surge.address WHERE directory_id = '{DEFAULT_DIRECTORY}' AND local_part = '{name}' AND state = 'reserved' AND identity_id IS NULL)"
            ),
        );
    }
}

#[test]
#[ignore = "requires a Postgres role that can create databases via DATABASE_URL"]
fn populated_database_preserves_identities_credentials_and_roundtrips() {
    scratch(|conn| {
        seed(conn);
        migrate(conn);
        assert_seeded(conn);
        // Existing usernames remain valid under the default directory policy.
        for name in ["Alice", "bob-smith"] {
            assert!(pyratite_engine::NamePolicy::Slug.validate(name).is_ok());
        }
        assert_sql(conn, "(SELECT count(*) = 2 FROM surge.identity)");
        assert_sql(conn, &format!(
            "NOT EXISTS (SELECT FROM surge.identity i LEFT JOIN surge.address a ON a.identity_id = i.id
                         WHERE i.directory_id <> '{DEFAULT_DIRECTORY}' OR a.id IS NULL OR a.state <> 'active')"
        ));
        assert_sql(
            conn,
            "NOT EXISTS (SELECT FROM surge.identity i JOIN surge.address a ON a.identity_id = i.id JOIN original_identities o ON (o.data->>'id')::uuid = i.id WHERE to_jsonb(i) - 'directory_id' <> o.data - 'username' OR a.local_part::text <> o.data->>'username')",
        );
        assert_sql(
            conn,
            &format!(
                "EXISTS (SELECT FROM surge.credential_password WHERE identity_id = '{ALICE}' AND hash = 'preserved-hash')"
            ),
        );
        assert_sql(
            conn,
            &format!(
                "EXISTS (SELECT FROM surge.session WHERE identity_id = '{ALICE}' AND revoked_at IS NULL)"
            ),
        );
        assert_sql(
            conn,
            &format!(
                "EXISTS (SELECT FROM surge.identity_link WHERE identity_id = '{BOB}' AND subject = 'contact@example.test' AND verified_at IS NOT NULL)"
            ),
        );
        conn.revert_last_migration(MIGRATIONS).unwrap();
        assert_sql(
            conn,
            "NOT EXISTS ((SELECT to_jsonb(i) FROM surge.identity i EXCEPT SELECT data FROM original_identities) UNION ALL (SELECT data FROM original_identities EXCEPT SELECT to_jsonb(i) FROM surge.identity i))",
        );
        assert_sql(
            conn,
            "NOT EXISTS (SELECT FROM information_schema.tables WHERE table_schema = 'surge' AND table_name IN ('directory', 'domain', 'directory_role', 'address'))",
        );
        assert_sql(
            conn,
            "NOT EXISTS (SELECT FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE n.nspname = 'surge' AND t.typname = 'name_policy')",
        );
        migrate(conn);
        assert_seeded(conn);
    });
}

#[test]
#[ignore = "requires a Postgres role that can create databases via DATABASE_URL"]
fn empty_database_seeds_a_domainless_directory_and_roundtrips() {
    scratch(|conn| {
        migrate(conn);
        assert_seeded(conn);
        assert_sql(conn, "NOT EXISTS (SELECT FROM surge.identity)");
        conn.revert_last_migration(MIGRATIONS).unwrap();
        migrate(conn);
        assert_seeded(conn);
    });
}

#[test]
#[ignore = "requires a Postgres role that can create databases via DATABASE_URL"]
fn directory_address_domain_and_role_constraints_hold() {
    scratch(|conn| {
        seed(conn);
        migrate(conn);
        conn.batch_execute(&format!(
            "INSERT INTO surge.directory (id, kind) VALUES ('{OTHER_DIRECTORY}', 'managed');
             INSERT INTO surge.domain (name, directory_id) VALUES ('Example.test', '{DEFAULT_DIRECTORY}');
             UPDATE surge.directory SET primary_domain = 'example.test' WHERE id = '{DEFAULT_DIRECTORY}';
             INSERT INTO surge.directory_role (identity_id, directory_id, role) VALUES ('{ALICE}', '{DEFAULT_DIRECTORY}', 'admin');
             INSERT INTO surge.address (directory_id, local_part, state) VALUES ('{OTHER_DIRECTORY}', 'alice', 'active'), ('{OTHER_DIRECTORY}', 'sales', 'reserved');"
        )).unwrap();
        assert_sql(
            conn,
            &format!(
                "EXISTS (SELECT FROM surge.directory WHERE id = '{OTHER_DIRECTORY}' AND name_policy = 'slug')"
            ),
        );
        conn.batch_execute(&format!(
            "UPDATE surge.directory SET name_policy = 'dotted' WHERE id = '{OTHER_DIRECTORY}'"
        ))
        .unwrap();
        for invalid in [
            format!(
                "INSERT INTO surge.address (directory_id, local_part, state) VALUES ('{DEFAULT_DIRECTORY}', 'ALICE', 'active')"
            ),
            format!(
                "INSERT INTO surge.address (directory_id, local_part, identity_id, state) VALUES ('{DEFAULT_DIRECTORY}', 'second-name', '{ALICE}', 'active')"
            ),
            format!(
                "INSERT INTO surge.address (directory_id, local_part, identity_id, state) VALUES ('{OTHER_DIRECTORY}', 'wrong-directory', '{BOB}', 'active')"
            ),
            format!("UPDATE surge.address SET state = 'reserved' WHERE identity_id = '{ALICE}'"),
            format!(
                "INSERT INTO surge.address (directory_id, local_part, state) VALUES ('{DEFAULT_DIRECTORY}', 'bad-state', 'deleted')"
            ),
            format!(
                "INSERT INTO surge.domain (name, directory_id) VALUES ('EXAMPLE.TEST', '{OTHER_DIRECTORY}')"
            ),
            format!(
                "INSERT INTO surge.domain (name, directory_id) VALUES ('second.test', '{DEFAULT_DIRECTORY}')"
            ),
            format!(
                "UPDATE surge.directory SET primary_domain = 'example.test' WHERE id = '{OTHER_DIRECTORY}'"
            ),
            format!(
                "INSERT INTO surge.directory_role (identity_id, directory_id, role) VALUES ('{ALICE}', '{OTHER_DIRECTORY}', 'admin')"
            ),
            format!(
                "UPDATE surge.directory SET name_policy = 'unknown' WHERE id = '{OTHER_DIRECTORY}'"
            ),
            format!("DELETE FROM surge.identity WHERE id = '{ALICE}'"),
        ] {
            assert!(conn.batch_execute(&invalid).is_err(), "accepted: {invalid}");
        }
        // Retirement preserves the address UUID and holds the name; removing
        // the identity then cascades its roles but leaves the address in place.
        conn.batch_execute(&format!(
            "CREATE TEMP TABLE original_address AS SELECT id FROM surge.address WHERE identity_id = '{ALICE}';
             UPDATE surge.address SET identity_id = NULL, state = 'retired' WHERE identity_id = '{ALICE}';
             DELETE FROM surge.identity WHERE id = '{ALICE}';"
        )).unwrap();
        assert_sql(
            conn,
            "EXISTS (SELECT FROM surge.address a JOIN original_address o USING (id) WHERE a.state = 'retired' AND a.identity_id IS NULL)",
        );
        assert_sql(conn, "NOT EXISTS (SELECT FROM surge.directory_role)");
        assert!(conn.batch_execute(&format!("INSERT INTO surge.address (directory_id, local_part, state) VALUES ('{DEFAULT_DIRECTORY}', 'alice', 'active')")).is_err());
    });
}

#[test]
#[ignore = "requires a Postgres role that can create databases via DATABASE_URL"]
fn reserved_legacy_collision_fails_atomically() {
    scratch(|conn| {
        conn.batch_execute(&format!("INSERT INTO surge.identity (id, username, display_name, created_at, updated_at) VALUES ('{ALICE}', 'ADMIN', 'Legacy Admin', now(), now())")).unwrap();
        let pending = conn.pending_migrations(MIGRATIONS).unwrap();
        assert!(conn.run_migration(&pending[0]).is_err());
        assert_sql(
            conn,
            &format!(
                "EXISTS (SELECT FROM surge.identity WHERE id = '{ALICE}' AND username::text = 'ADMIN')"
            ),
        );
        assert_sql(
            conn,
            "NOT EXISTS (SELECT FROM information_schema.tables WHERE table_schema = 'surge' AND table_name = 'directory')",
        );
        assert_sql(
            conn,
            "NOT EXISTS (SELECT FROM __diesel_schema_migrations WHERE version = '00000000000022')",
        );
    });
}

#[test]
#[ignore = "requires a Postgres role that can create databases via DATABASE_URL"]
fn rollback_refuses_unrepresentable_identities_without_data_loss() {
    scratch(|conn| {
        seed(conn);
        migrate(conn);
        conn.batch_execute(&format!(
            "INSERT INTO surge.directory (id, kind) VALUES ('{OTHER_DIRECTORY}', 'managed')"
        ))
        .unwrap();
        // A held address prevents moving its identity alone.
        conn.batch_execute(&format!(
            "UPDATE surge.identity SET directory_id = '{OTHER_DIRECTORY}' WHERE id = '{BOB}'"
        ))
        .unwrap_err();
        conn.batch_execute(&format!(
            "UPDATE surge.address SET identity_id = NULL, state = 'retired' WHERE identity_id = '{BOB}';
             UPDATE surge.identity SET directory_id = '{OTHER_DIRECTORY}' WHERE id = '{BOB}';
             INSERT INTO surge.address (directory_id, local_part, identity_id, state) VALUES ('{OTHER_DIRECTORY}', 'alice', '{BOB}', 'active');"
        )).unwrap();
        assert!(conn.revert_last_migration(MIGRATIONS).is_err());
        assert_sql(conn, "(SELECT count(*) = 2 FROM surge.identity)");
        assert_sql(
            conn,
            "(SELECT count(*) = 2 FROM surge.address WHERE identity_id IS NOT NULL)",
        );
        assert_sql(
            conn,
            "EXISTS (SELECT FROM __diesel_schema_migrations WHERE version = '00000000000022')",
        );
        assert_sql(
            conn,
            "NOT EXISTS (SELECT FROM information_schema.columns WHERE table_schema = 'surge' AND table_name = 'identity' AND column_name = 'username')",
        );
        conn.batch_execute(&format!("UPDATE surge.address SET identity_id = NULL, state = 'retired' WHERE identity_id = '{BOB}'")).unwrap();
        assert!(conn.revert_last_migration(MIGRATIONS).is_err());
        assert_sql(conn, "(SELECT count(*) = 2 FROM surge.identity)");
    });
}
