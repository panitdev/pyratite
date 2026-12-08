//! DATABASE_URL=postgres://surge_test@127.0.0.1:55444/postgres cargo test -p surge-server --test directory_cli -- --ignored
// PostgreSQL only until the SQLite test harness lands (surge-xkl, phase 3).
#![cfg(feature = "postgres")]
use diesel::{Connection, PgConnection, RunQueryDsl, connection::SimpleConnection};
use serde_json::Value;
use std::process::{Command, Output};
use uuid::Uuid;

struct Database {
    admin: PgConnection,
    name: String,
}
impl Drop for Database {
    fn drop(&mut self) {
        self.admin
            .batch_execute(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
            .unwrap();
    }
}

fn run(url: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_surge-server"))
        .env("DATABASE_URL", url)
        // Removed settings must not reject startup or override directory policy.
        .env("SURGE_REGISTRATION", "obsolete-invalid-value")
        .env_remove("SURGE_OAUTH_ISSUER")
        .env_remove("SURGE_BARE_IDENTIFIER_DIRECTORY")
        .args(args)
        .output()
        .unwrap()
}
fn ok(url: &str, args: &[&str]) -> Value {
    let result = run(url, args);
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
#[cfg_attr(feature = "postgres", ignore = "requires Postgres with CREATE DATABASE via DATABASE_URL")]
fn operator_can_configure_cutover_and_grant_roles() {
    let base = std::env::var("DATABASE_URL").unwrap();
    let mut admin = PgConnection::establish(&base).unwrap();
    let name = format!("surge_directory_cli_{}", Uuid::now_v7().simple());
    admin
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .unwrap();
    let _db = Database {
        admin,
        name: name.clone(),
    };
    let mut url = url::Url::parse(&base).unwrap();
    url.set_path(&format!("/{name}"));
    let url = url.as_str();
    let seed = surge_engine::DEFAULT_DIRECTORY_ID.to_string();
    let list = ok(url, &["directory", "list"]);
    assert_eq!(list[0]["id"], seed);
    assert_eq!(list[0]["signup_policy"], "self_service");
    let updated = ok(
        url,
        &[
            "directory",
            "update",
            &seed,
            "--kind",
            "managed",
            "--signup-policy",
            "admin_only",
        ],
    );
    assert_eq!(updated["kind"], "managed");
    assert_eq!(updated["signup_policy"], "admin_only");
    let domain = ok(
        url,
        &[
            "directory",
            "domain",
            "add",
            &seed,
            "staff.example",
            "--verified",
        ],
    );
    assert!(domain["verified_at"].is_string());
    let new = ok(
        url,
        &[
            "directory",
            "create",
            "--kind",
            "open",
            "--signup-policy",
            "self_service",
        ],
    );
    let public = new["id"].as_str().unwrap();
    assert_eq!(new["name_policy"], "slug");
    let domain = ok(
        url,
        &["directory", "domain", "add", public, "PUBLIC.example"],
    );
    assert!(domain["verified_at"].is_null());
    assert!(
        !run(
            url,
            &["directory", "domain", "verify", &seed, "public.example"]
        )
        .status
        .success()
    );
    let verified = ok(
        url,
        &["directory", "domain", "verify", public, "public.example"],
    );
    assert!(verified["verified_at"].is_string());
    assert_eq!(
        ok(
            url,
            &["directory", "domain", "verify", public, "public.example"]
        ),
        verified
    );
    assert!(
        !run(
            url,
            &["directory", "domain", "add", public, "second.example"]
        )
        .status
        .success()
    );
    let default = ok(url, &["directory", "create"]);
    assert_eq!(default["signup_policy"], "admin_only");
    let dotted = ok(url, &["directory", "create", "--name-policy", "dotted"]);
    assert_eq!(dotted["name_policy"], "dotted");
    let identity = Uuid::now_v7().to_string();
    let mut conn = PgConnection::establish(url).unwrap();
    // The role composite FK permits only members of the target directory.
    conn.batch_execute(&format!("INSERT INTO surge.identity (id, directory_id, display_name, created_at, updated_at) VALUES ('{identity}', '{seed}', 'Operator', now(), now())")).unwrap();
    for _ in 0..2 {
        ok(
            url,
            &["directory", "role", "grant", &seed, &identity, "admin"],
        );
    }
    assert!(
        !run(
            url,
            &["directory", "role", "grant", public, &identity, "admin"]
        )
        .status
        .success()
    );
    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        count: i64,
    }
    assert_eq!(
        diesel::sql_query("SELECT count(*) FROM surge.directory_role")
            .get_result::<Count>(&mut conn)
            .unwrap()
            .count,
        1
    );
    assert!(
        diesel::sql_query(
            "SELECT count(*) FROM surge.audit_log WHERE action = 'grant_directory_role'"
        )
        .get_result::<Count>(&mut conn)
        .unwrap()
        .count
            >= 2
    );
    assert!(!run(url, &["directory", "update", &seed]).status.success());
    assert!(
        !run(url, &["directory", "create", "--kind", "unknown"])
            .status
            .success()
    );
    let list = ok(url, &["directory", "list"]);
    assert_eq!(list[0]["primary_domain"], "staff.example");
}
