//! The operator CLI's commands that remove a second factor, run as the real
//! binary beside an engine on the same database.
//!
//! ```sh
//! DATABASE_URL=postgres://... cargo test -p pyratite-server --test identity_cli -- --ignored
//! cargo test -p pyratite-server --no-default-features --features sqlite --test identity_cli
//! ```

#[path = "../../pyratite-engine/tests/support/test_db.rs"]
mod test_db;

use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use pyratite::{EmbeddedConfig, EmbeddedProvider};
use pyratite_engine::DirectCaller::Provider;
use pyratite_engine::{
    AuthError, AuthMethod, CompletedLogin, Engine, Identity, IssuedSession, PassphraseProof,
    Password, Username, VerifiedLogin,
};
use serde_json::{Value, json};

const PEPPER: &str = "cli-test-pepper";
const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "a completely new password";

fn password(value: &str) -> Password {
    Password::new(value.to_owned().into()).unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

/// One account, `alice`, with a session.
struct Setup {
    db: test_db::TestDb,
    engine: Arc<Engine>,
    alice: Identity,
    session: IssuedSession,
}

impl Setup {
    async fn new() -> Self {
        let db = test_db::TestDb::new();
        let provider = EmbeddedProvider::new(EmbeddedConfig {
            database_url: db.url().into(),
            pepper: PEPPER.to_owned().into(),
            session_ttl: std::time::Duration::from_secs(3600),
            bare_identifier_directory: None,
            dev: false,
        })
        .await
        .unwrap();
        let engine = provider.engine();
        let directory = engine.single_directory_id().await.unwrap();
        let name = Username::new("alice").unwrap();
        let alice = engine.create_identity(directory, &name, "Alice").await.unwrap();
        engine.set_password(alice.id, &password(PASSWORD)).await.unwrap();
        let session = engine.mint_session(alice.id, AuthMethod::Password).await.unwrap();
        Self { db, engine, alice, session }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pyratite-server"));
        command
            .arg("identity")
            .args(args)
            .env("DATABASE_URL", self.db.url())
            .env("PYRATITE_PEPPER", PEPPER)
            .env("USER", "olivia")
            .env_remove("RUST_LOG")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        stdout(&output)
    }

    /// Runs a command that must fail, and returns its error.
    fn refused(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert_eq!(stdout(&output), "");
        String::from_utf8(output.stderr).unwrap()
    }

    /// Turns TOTP on and returns a code that is still unused.
    async fn totp(&self) -> String {
        let enrolled = self.engine.begin_totp_enrollment(self.alice.id).await.unwrap();
        let secret = totp_rs::Secret::Encoded(enrolled.secret_base32).to_bytes().unwrap();
        let sha1 = totp_rs::Algorithm::SHA1;
        let totp = totp_rs::TOTP::new_unchecked(sha1, 6, 1, 30, secret, None, "test".into());
        let now = chrono::Utc::now().timestamp() as u64;
        self.engine.confirm_totp(self.alice.id, &totp.generate(now)).await.unwrap();
        totp.generate(now + 30)
    }

    async fn passphrase(&self) -> String {
        let phrase = self.engine.begin_passphrase_enrollment(self.alice.id).await.unwrap();
        self.engine.confirm_passphrase(self.alice.id, &phrase, None).await.unwrap();
        phrase
    }

    async fn verify_passphrase(&self, phrase: &str) -> Result<PassphraseProof, AuthError> {
        self.engine
            .verify_login_passphrase_in_directory(
                Some(self.alice.directory_id),
                &self.alice.username,
                phrase,
            )
            .await
            .map(|(_, proof)| proof)
    }

    async fn sign_in(&self) -> Result<IssuedSession, AuthError> {
        self.engine
            .authenticate_password_direct(
                Provider,
                Some(self.alice.directory_id),
                &self.alice.username,
                &password(PASSWORD),
            )
            .await
    }

    /// A browser login that has identified the user: its ID and CSRF token.
    async fn flow(&self) -> (String, String) {
        let flow = self.engine.create_login_flow(None).await.unwrap();
        let (name, directory) = (self.alice.username.as_str(), Some(self.alice.directory_id));
        self.engine
            .identify_login_flow(&flow.id, &flow.csrf_token, name, directory)
            .await
            .unwrap();
        (flow.id, flow.csrf_token)
    }

    /// The same, past the password and waiting for a code.
    async fn flow_awaiting_code(&self) -> (String, String) {
        let flow = self.flow().await;
        let (_, proof) = self
            .engine
            .verify_login_password_in_directory(
                Some(self.alice.directory_id),
                &self.alice.username,
                &password(PASSWORD),
            )
            .await
            .unwrap();
        self.engine.set_flow_awaiting_totp(&flow.0, proof).await.unwrap();
        flow
    }

    /// The audit entries for removed factors: action, actor, subject, detail.
    async fn removals(&self) -> Vec<(String, Value, Value, Option<Value>)> {
        use pyratite_engine::schema::audit_log;
        audit_log::table
            .filter(audit_log::action.eq_any(["totp_removed", "passphrase_removed"]))
            .order(audit_log::id.asc())
            .select((audit_log::action, audit_log::actor, audit_log::subject, audit_log::detail))
            .load(&mut self.db.async_conn().await)
            .await
            .unwrap()
    }

    fn removal(&self, action: &str, confirmed: bool) -> (String, Value, Value, Option<Value>) {
        (
            action.into(),
            json!({"type": "operator", "name": "olivia"}),
            json!({"identity_id": self.alice.id, "username": "alice"}),
            Some(json!({"confirmed": confirmed})),
        )
    }

    /// Rows of both factors, confirmed or not.
    fn stored_factors(&self) -> i64 {
        test_db::count(
            &mut self.db.conn(),
            "(SELECT count(*) FROM pyratite.credential_totp) + (SELECT count(*) FROM pyratite.credential_passphrase)",
        )
    }
}

async fn finish(
    engine: &Engine,
    flow: &(String, String),
    login: VerifiedLogin,
) -> Result<CompletedLogin, AuthError> {
    engine.finish_login_flow(&flow.0, &flow.1, None, None, false, login, "test", None).await
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(feature = "postgres", ignore = "requires Postgres with CREATE DATABASE via DATABASE_URL")]
async fn removing_totp_ends_logins_that_wait_for_a_code() {
    let s = Setup::new().await;
    let phrase = s.passphrase().await;
    let enrolled = s.engine.begin_totp_enrollment(s.alice.id).await.unwrap();
    // Not confirmed yet: it can be removed, and then no longer be confirmed.
    assert_eq!(
        s.ok(&["remove-totp", "alice"]),
        "TOTP removed for alice.\nLogins waiting for a code have ended. Existing sessions stay valid.\n"
    );
    let secret = totp_rs::Secret::Encoded(enrolled.secret_base32).to_bytes().unwrap();
    let totp =
        totp_rs::TOTP::new_unchecked(totp_rs::Algorithm::SHA1, 6, 1, 30, secret, None, "t".into());
    let confirmed = s.engine.confirm_totp(s.alice.id, &totp.generate_current().unwrap()).await;
    assert!(matches!(confirmed, Err(AuthError::NotFound)));

    let code = s.totp().await;
    let Err(AuthError::TotpRequired(direct)) = s.sign_in().await else {
        panic!("expected a pending login");
    };
    let browser = s.flow_awaiting_code().await;
    s.ok(&["remove-totp", "alice", "--directory-id", &s.alice.directory_id.to_string()]);

    let result = s.engine.authenticate_totp_direct(Provider, &direct.token, &code).await;
    assert!(matches!(result, Err(AuthError::InvalidToken)));
    let result = finish(&s.engine, &browser, VerifiedLogin::Totp(s.alice.id, code)).await;
    assert!(matches!(result, Err(AuthError::InvalidToken)));

    // The password alone signs in again, and nothing else changed.
    s.sign_in().await.unwrap();
    s.engine.verify_session(&s.session.token).await.unwrap();
    s.verify_passphrase(&phrase).await.unwrap();
    let expected = [s.removal("totp_removed", false), s.removal("totp_removed", true)];
    assert_eq!(s.removals().await, expected);
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(feature = "postgres", ignore = "requires Postgres with CREATE DATABASE via DATABASE_URL")]
async fn removing_a_passphrase_ends_logins_and_recoveries_that_use_it() {
    let s = Setup::new().await;
    // Not confirmed yet: it can be removed, and then no longer be confirmed.
    let phrase = s.engine.begin_passphrase_enrollment(s.alice.id).await.unwrap();
    assert_eq!(
        s.ok(&["remove-passphrase", "alice"]),
        "Passphrase removed for alice.\nIt no longer signs in or recovers the account. Existing sessions stay valid.\n"
    );
    let confirmed = s.engine.confirm_passphrase(s.alice.id, &phrase, None).await;
    assert!(matches!(confirmed, Err(AuthError::NotFound)));

    let phrase = s.passphrase().await;
    let mut proofs = Vec::new();
    for _ in 0..4 {
        proofs.push(s.verify_passphrase(&phrase).await.unwrap());
    }
    s.ok(&["remove-passphrase", "alice"]);
    assert!(matches!(s.verify_passphrase(&phrase).await, Err(AuthError::InvalidCredentials)));

    // Enrolling another passphrase does not bring them back.
    for enroll in [false, true] {
        if enroll {
            s.passphrase().await;
        }
        for login in [
            VerifiedLogin::Passphrase(proofs.pop().unwrap()),
            VerifiedLogin::Recover(proofs.pop().unwrap(), password(NEW_PASSWORD)),
        ] {
            let result = finish(&s.engine, &s.flow().await, login).await;
            assert!(matches!(result, Err(AuthError::InvalidCredentials)));
        }
    }

    s.sign_in().await.unwrap();
    s.engine.verify_session(&s.session.token).await.unwrap();
    let expected =
        [s.removal("passphrase_removed", false), s.removal("passphrase_removed", true)];
    assert_eq!(s.removals().await, expected);
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(feature = "postgres", ignore = "requires Postgres with CREATE DATABASE via DATABASE_URL")]
async fn a_removal_that_does_not_apply_fails_and_changes_nothing() {
    let s = Setup::new().await;
    let directory = s.alice.directory_id;
    // Each command with only the other factor enrolled.
    s.passphrase().await;
    let error = s.refused(&["remove-totp", "alice"]);
    assert_eq!(error, "Error: alice has no TOTP; nothing changed\n");
    s.engine.remove_passphrase(s.alice.id).await.unwrap();
    s.totp().await;
    let error = s.refused(&["remove-passphrase", "alice"]);
    assert_eq!(error, "Error: alice has no passphrase; nothing changed\n");

    s.engine.remove_totp(s.alice.id).await.unwrap();
    s.passphrase().await;
    s.totp().await;
    for command in ["remove-totp", "remove-passphrase"] {
        let error = s.refused(&[command, "bob"]);
        assert_eq!(error, format!("Error: no identity named bob in directory {directory}\n"));
        let other = uuid::Uuid::new_v4().to_string();
        let error = s.refused(&[command, "alice", "--directory-id", &other]);
        assert_eq!(error, format!("Error: no identity named alice in directory {other}\n"));
    }
    s.engine.create_directory("managed", "admin_only", "slug").await.unwrap();
    for command in ["remove-totp", "remove-passphrase"] {
        s.refused(&[command, "alice"]);
    }
    assert_eq!(s.stored_factors(), 2);
    assert_eq!(s.removals().await, []);
}

/// The documented order for an account someone else may have had access to.
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(feature = "postgres", ignore = "requires Postgres with CREATE DATABASE via DATABASE_URL")]
async fn a_disabled_account_can_be_cleared_and_handed_back() {
    let s = Setup::new().await;
    let phrase = s.passphrase().await;
    s.totp().await;
    s.ok(&["disable", "alice"]);
    assert!(matches!(s.verify_passphrase(&phrase).await, Err(AuthError::IdentityDisabled)));
    s.ok(&["remove-passphrase", "alice"]);
    s.ok(&["remove-totp", "alice"]);
    let reset = s.ok(&["reset-password", "alice"]);
    s.ok(&["enable", "alice"]);

    assert_eq!(s.stored_factors(), 0);
    assert!(s.engine.verify_session(&s.session.token).await.is_err());
    assert!(matches!(s.verify_passphrase(&phrase).await, Err(AuthError::InvalidCredentials)));
    assert!(matches!(s.sign_in().await, Err(AuthError::InvalidCredentials)));
    let temporary = reset.lines().next().unwrap().rsplit(' ').next().unwrap();
    s.engine
        .authenticate_password_direct(
            Provider,
            Some(s.alice.directory_id),
            &s.alice.username,
            &password(temporary),
        )
        .await
        .unwrap();
}

#[cfg(feature = "postgres")]
async fn wait_for_blocked(conn: &mut test_db::Conn, wanted: i64) {
    let blocked = "SELECT count(*) FROM pg_stat_activity \
                       WHERE datname = current_database() AND wait_event_type = 'Lock'";
    for _ in 0..200 {
        if test_db::count(conn, blocked) == wanted {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("expected {wanted} blocked transactions");
}

/// Freeze removal while it locks the original waiting flow. Neither a new
/// direct login nor a browser transition can enter the old challenge then.
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires PostgreSQL with CREATE DATABASE"]
async fn removal_serializes_new_totp_challenges() {
    let s = Arc::new(Setup::new().await);
    s.totp().await;
    s.flow_awaiting_code().await;
    let (flow, _) = s.flow().await;
    let (_, proof) = s
        .engine
        .verify_login_password_in_directory(
            Some(s.alice.directory_id),
            &s.alice.username,
            &password(PASSWORD),
        )
        .await
        .unwrap();

    let (mut holder, mut watcher) = (s.db.conn(), s.db.conn());
    test_db::exec(
        &mut holder,
        "BEGIN; SELECT id FROM pyratite.login_flow WHERE state = 'awaiting_totp' FOR UPDATE",
    );
    let removal = s.command(&["remove-totp", "alice"]).spawn().unwrap();
    wait_for_blocked(&mut watcher, 1).await;
    let browser = tokio::spawn({
        let engine = s.engine.clone();
        async move { engine.set_flow_awaiting_totp(&flow, proof).await }
    });
    let direct = tokio::spawn({
        let s = s.clone();
        async move { s.sign_in().await }
    });
    wait_for_blocked(&mut watcher, 3).await;
    test_db::exec(&mut holder, "COMMIT");
    assert!(removal.wait_with_output().unwrap().status.success());
    assert!(matches!(
        browser.await.unwrap(),
        Err(AuthError::InvalidToken)
    ));
    direct.await.unwrap().unwrap();
    assert_eq!(
        test_db::count(
            &mut watcher,
            "SELECT count(*) FROM pyratite.login_flow WHERE state = 'awaiting_totp'"
        ),
        0
    );
}

/// A removal and a login that overlap, in both orders. Writing the audit entry
/// is the last step of each, so holding that table stops the first one with
/// all its locks taken, and the second one behind it.
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a PostgreSQL DATABASE_URL that can create databases"]
async fn a_removal_and_a_login_in_progress_wait_for_each_other() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Kind {
        Passphrase,
        Recover,
        Totp,
    }

    for kind in [Kind::Passphrase, Kind::Recover, Kind::Totp] {
        for removal_first in [true, false] {
            let s = Setup::new().await;
            let (command, flow, login) = if kind == Kind::Totp {
                let code = s.totp().await;
                let flow = s.flow_awaiting_code().await;
                ("remove-totp", flow, VerifiedLogin::Totp(s.alice.id, code))
            } else {
                let phrase = s.passphrase().await;
                let proof = s.verify_passphrase(&phrase).await.unwrap();
                let login = match kind {
                    Kind::Recover => VerifiedLogin::Recover(proof, password(NEW_PASSWORD)),
                    _ => VerifiedLogin::Passphrase(proof),
                };
                ("remove-passphrase", s.flow().await, login)
            };
            let engine = s.engine.clone();
            let login = async move { finish(&engine, &flow, login).await };

            let (mut holder, mut watcher) = (s.db.conn(), s.db.conn());
            test_db::exec(&mut holder, "BEGIN; LOCK TABLE pyratite.audit_log IN SHARE MODE");
            let (removal, login) = if removal_first {
                let removal = s.command(&[command, "alice"]).spawn().unwrap();
                wait_for_blocked(&mut watcher, 1).await;
                let login = tokio::spawn(login);
                wait_for_blocked(&mut watcher, 2).await;
                (removal, login)
            } else {
                let login = tokio::spawn(login);
                wait_for_blocked(&mut watcher, 1).await;
                let removal = s.command(&[command, "alice"]).spawn().unwrap();
                wait_for_blocked(&mut watcher, 2).await;
                (removal, login)
            };
            test_db::exec(&mut holder, "COMMIT");

            let case = format!("{kind:?}, removal first: {removal_first}");
            let removal = removal.wait_with_output().unwrap();
            assert!(removal.status.success(), "{case}: {removal:?}");
            let result = login.await.unwrap();
            if removal_first {
                let error = result.err().expect(&case);
                match kind {
                    Kind::Totp => assert!(matches!(error, AuthError::InvalidToken), "{case}"),
                    _ => assert!(matches!(error, AuthError::InvalidCredentials), "{case}"),
                }
                // No session, and no new password.
                s.engine.verify_session(&s.session.token).await.unwrap();
                s.engine.verify_password_by_id(s.alice.id, &password(PASSWORD)).await.unwrap();
                let sessions = test_db::count(&mut watcher, "SELECT count(*) FROM pyratite.session");
                assert_eq!(sessions, 1, "{case}");
            } else {
                // It completed first, and its session is an existing one.
                let login = result.unwrap_or_else(|error| panic!("{case}: {error}"));
                s.engine.verify_session(&login.issued.token).await.unwrap();
            }
            assert_eq!(s.stored_factors(), 0, "{case}");
            assert_eq!(s.removals().await.len(), 1, "{case}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires PostgreSQL with CREATE DATABASE"
)]
async fn failed_operator_audit_preserves_account_state_and_sessions() {
    let s = Setup::new().await;
    let fail = || {
        test_db::exec(
            &mut s.db.conn(),
            "ALTER TABLE pyratite.audit_log RENAME TO audit_log_away",
        )
    };
    let restore = || {
        test_db::exec(
            &mut s.db.conn(),
            "ALTER TABLE pyratite.audit_log_away RENAME TO audit_log",
        )
    };
    fail();
    s.refused(&["disable", "alice"]);
    s.engine.verify_session(&s.session.token).await.unwrap();
    restore();
    s.ok(&["disable", "alice"]);
    fail();
    s.refused(&["enable", "alice"]);
    let identity = s.engine.get_identity(s.alice.id).await.unwrap();
    assert_eq!(identity.state, pyratite_engine::IdentityState::Disabled);
    restore();
    s.ok(&["enable", "alice"]);
    assert!(s.engine.verify_session(&s.session.token).await.is_err());
}
