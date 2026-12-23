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
        // Only `serve` needs these.
        .env_remove("PYRATITE_COOKIE_DOMAIN")
        .env_remove("PYRATITE_AUTH_UI_ORIGIN")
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

#[test]
#[cfg_attr(feature = "postgres", ignore = "requires Postgres with CREATE DATABASE via DATABASE_URL")]
fn reserved_names_lists_their_holders_and_changes_nothing() {
    let db = test_db::TestDb::new();
    let url = db.url();
    let url = url.as_str();
    assert_eq!(ok(url, &["directory", "reserved-names"]), serde_json::json!([]));

    let directory = ok(url, &["directory", "create"])["id"].as_str().unwrap().to_owned();
    let mut conn = db.conn();
    let mut holders = Vec::new();
    for name in ["Postmaster", "admin", "alice"] {
        let id = Uuid::now_v7().to_string();
        test_db::exec(&mut conn, &format!(
            "INSERT INTO pyratite.identity (id, directory_id, display_name, created_at, updated_at) VALUES ('{id}', '{directory}', 'Holder', now(), now());
             INSERT INTO pyratite.address (id, directory_id, local_part, identity_id, state) VALUES ('{}', '{directory}', '{name}', '{id}', 'active');",
            Uuid::now_v7()
        ));
        holders.push(id);
    }
    let rows = "(SELECT count(*) FROM pyratite.address) * 1000 + (SELECT count(*) FROM pyratite.audit_log)";
    let before = test_db::count(&mut conn, rows);
    let listed = ok(url, &["directory", "reserved-names"]);
    let mut listed: Vec<_> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            assert_eq!(row["directory_id"], directory.as_str());
            assert_eq!(row["state"], "active");
            (row["username"].as_str().unwrap(), row["id"].as_str().unwrap())
        })
        .collect();
    listed.sort();
    assert_eq!(listed, [("admin", holders[1].as_str()), ("postmaster", &holders[0])]);
    assert_eq!(test_db::count(&mut conn, rows), before);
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

/// `serve` in the environment `vars`, on an address it cannot listen on, so
/// that it exits once it has started up. Returns all it printed.
fn serve_until_listening(vars: &[(&str, &str)]) -> String {
    let db = test_db::TestDb::new();
    let output = Command::new(env!("CARGO_BIN_EXE_pyratite-server"))
        .arg("serve")
        .env("DATABASE_URL", db.url())
        .env("PYRATITE_PEPPER", "cli-test-pepper")
        .env("PYRATITE_COOKIE_DOMAIN", ".example.com")
        .env("PYRATITE_AUTH_UI_ORIGIN", "https://auth.example.com")
        .env("PYRATITE_BIND", "127.0.0.1:99999")
        .env_remove("RUST_LOG")
        .envs(vars.iter().copied())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let text = [output.stdout, output.stderr].concat();
    String::from_utf8(text).unwrap()
}

#[test]
#[cfg_attr(feature = "postgres", ignore = "requires Postgres with CREATE DATABASE via DATABASE_URL")]
fn serve_shows_warnings_unless_told_otherwise() {
    let warning = "no redirect-mode consumer return_origins are registered";
    for vars in [&[][..], &[("RUST_LOG", "")]] {
        let output = serve_until_listening(vars);
        assert!(output.contains(warning), "{vars:?}: {output}");
    }
    let output = serve_until_listening(&[("RUST_LOG", "error")]);
    assert!(!output.contains(warning), "{output}");
}

#[test]
fn serve_refuses_to_start_without_a_cookie_domain_or_an_auth_ui() {
    let settings = [
        ("PYRATITE_COOKIE_DOMAIN", ".example.com"),
        ("PYRATITE_AUTH_UI_ORIGIN", "https://auth.example.com"),
    ];
    for (missing, _) in settings {
        let output = Command::new(env!("CARGO_BIN_EXE_pyratite-server"))
            .arg("serve")
            .env("DATABASE_URL", pyratite::dev::DATABASE_URL)
            .env("PYRATITE_PEPPER", "cli-test-pepper")
            .env("PYRATITE_BIND", "127.0.0.1:99999")
            .envs(settings)
            .env_remove(missing)
            .env_remove(missing.replace("PYRATITE_", "SURGE_"))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{missing}");
        assert!(stderr.contains(&format!("{missing} is required")), "{stderr}");
    }
}
