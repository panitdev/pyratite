//! The operator CLI's directory commands, run as the real binary.
//!
//! ```sh
//! DATABASE_URL=postgres://pyratite_test@127.0.0.1:55444/postgres cargo test -p pyratite-server --test directory_cli -- --ignored
//! cargo test -p pyratite-server --no-default-features --features sqlite --test directory_cli
//! ```

#[path = "../../pyratite-engine/tests/support/test_db.rs"]
mod test_db;

use serde_json::Value;
use std::process::{Command, Output};
use uuid::Uuid;

fn run(url: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pyratite-server"))
        .env("DATABASE_URL", url)
        .env("PYRATITE_PEPPER", "cli-test-pepper")
        // Removed settings must not reject startup or override directory policy.
        .env("PYRATITE_REGISTRATION", "obsolete-invalid-value")
        .env_remove("PYRATITE_OAUTH_ISSUER")
        .env_remove("PYRATITE_BARE_IDENTIFIER_DIRECTORY")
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
    let db = test_db::TestDb::new();
    let url = db.url();
    let url = url.as_str();
    let seed = pyratite_engine::DEFAULT_DIRECTORY_ID.to_string();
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
    let mut conn = db.conn();
    // The role composite FK permits only members of the target directory.
    test_db::exec(&mut conn, &format!("INSERT INTO pyratite.identity (id, directory_id, display_name, created_at, updated_at) VALUES ('{identity}', '{seed}', 'Operator', now(), now())"));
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
    assert_eq!(
        test_db::count(&mut conn, "SELECT count(*) FROM pyratite.directory_role"),
        1
    );
    assert!(
        test_db::count(
            &mut conn,
            "SELECT count(*) FROM pyratite.audit_log WHERE action = 'grant_directory_role'"
        ) >= 2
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

/// Every command but `dev` checks the pepper, before opening the database.
#[test]
fn commands_refuse_a_missing_empty_or_published_pepper() {
    let commands: [&[&str]; 5] = [
        &["serve"],
        &["directory", "list"],
        &["identity", "reset-password", "someone"],
        &["svc", "list"],
        &["oauth", "key", "list"],
    ];
    let peppers = [
        (None, "PYRATITE_PEPPER is required"),
        (Some(""), "PYRATITE_PEPPER must not be empty"),
        (Some(" "), "PYRATITE_PEPPER must not be empty"),
        (Some("dev-pepper-change-me"), "PYRATITE_PEPPER is a published"),
        (Some(pyratite::dev::PEPPER), "PYRATITE_PEPPER is a published"),
    ];
    for args in commands {
        for (pepper, message) in peppers {
            let mut command = Command::new(env!("CARGO_BIN_EXE_pyratite-server"));
            command
                .args(args)
                .env("DATABASE_URL", pyratite::dev::DATABASE_URL)
                .env_remove("PYRATITE_PEPPER")
                .env_remove("SURGE_PEPPER");
            if let Some(pepper) = pepper {
                command.env("PYRATITE_PEPPER", pepper);
            }
            let output = command.output().unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{args:?} {pepper:?}");
            assert!(stderr.contains(message), "{args:?} {pepper:?}: {stderr}");
        }
    }
}
