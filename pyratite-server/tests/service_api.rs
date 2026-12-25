//! What the service API and the embedded provider store: registrations,
//! external links and audit entries.
//!
//! DATABASE_URL=postgres://pyratite_test@127.0.0.1:55449/postgres cargo test -p pyratite-server --test service_api -- --ignored
//! cargo test -p pyratite-server --no-default-features --features sqlite --test service_api

#[path = "../../pyratite-engine/tests/support/test_db.rs"]
mod test_db;

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use pyratite::router::{EngineRateLimiter, RateLimitConfig};
use pyratite::{
    AuthError, AuthProvider, EmbeddedConfig, EmbeddedProvider, IdentityId, ProfilePatch,
    RegisterRequest,
};
use pyratite_engine::{DEFAULT_DIRECTORY_ID, DirectCaller, IdentityState, Password, ServiceToken};
use pyratite_server::api::{AppState, service_v1};
use serde_json::{Value, json};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";

struct Service {
    db: test_db::TestDb,
    provider: Arc<EmbeddedProvider>,
    app: Router,
    /// The ID and token of the service `shop`.
    id: String,
    token: String,
}

impl Service {
    async fn new() -> Self {
        let db = test_db::TestDb::new();
        let provider = Arc::new(
            EmbeddedProvider::new(EmbeddedConfig {
                database_url: db.url().into(),
                pepper: "test-pepper".to_string().into(),
                session_ttl: Duration::from_secs(3600),
                bare_identifier_directory: Some(DEFAULT_DIRECTORY_ID),
                dev: false,
            })
            .await
            .unwrap(),
        );
        let engine = provider.engine();
        let token = ServiceToken::generate();
        let grants = [
            "direct_auth",
            "external_auth",
            "external_link",
            "identity_write",
            "revoke",
        ];
        let service = engine
            .create_service(
                "shop",
                token.hash(),
                grants.map(String::from).to_vec(),
                vec![],
            )
            .await
            .unwrap();
        let mut limits = RateLimitConfig::default();
        limits.register.max_attempts = 100;
        let app = service_v1::router_with_limiter(
            Arc::new(AppState {
                engine: engine.clone(),
                provider: provider.clone(),
                oauth_access_ttl: None,
                bare_identifier_directory: Some(DEFAULT_DIRECTORY_ID),
            }),
            Arc::new(EngineRateLimiter::new(engine.clone(), limits)),
        );
        Self {
            db,
            provider,
            app,
            id: service.id.to_string(),
            token: token.expose_secret().to_string(),
        }
    }

    async fn send(&self, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {}", self.token))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    async fn register(&self, name: &str) -> (StatusCode, Value) {
        let body = json!({"identifier": name, "password": PASSWORD, "display_name": name});
        self.send("POST", "/register", body).await
    }

    fn sql(&self, sql: &str) {
        test_db::exec(&mut self.db.conn(), sql);
    }

    fn count(&self, sql: &str) -> i64 {
        test_db::count(&mut self.db.conn(), sql)
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn a_registration_without_its_password_leaves_no_identity() {
    let s = Service::new().await;
    // Every password write fails until the table has its name back.
    s.sql("ALTER TABLE pyratite.credential_password RENAME TO credential_password_away");

    let (status, body) = s.register("through-service").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let through_provider = || RegisterRequest {
        identifier: "through-provider".into(),
        password: Password::new(PASSWORD.to_string().into()).unwrap(),
        display_name: "Provider".into(),
    };
    s.provider.register(through_provider()).await.unwrap_err();
    assert_eq!(s.count("SELECT count(*) FROM pyratite.identity"), 0);

    s.sql("ALTER TABLE pyratite.credential_password_away RENAME TO credential_password");
    assert_eq!(s.register("through-service").await.0, StatusCode::CREATED);
    s.provider.register(through_provider()).await.unwrap();
    let password = Password::new(PASSWORD.to_string().into()).unwrap();
    for name in ["through-service", "through-provider"] {
        s.provider
            .authenticate_password(name, &password)
            .await
            .unwrap();
    }
}

impl Service {
    /// The ID of a new identity.
    async fn identity(&self, name: &str) -> String {
        let (status, body) = self.register(name).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["id"].as_str().unwrap().to_string()
    }

    /// Links the external account `subject`. `verified: None` leaves the
    /// field out of the request.
    async fn link(&self, id: &str, subject: &str, verified: Option<bool>) -> (StatusCode, Value) {
        let mut body = json!({"provider": "email", "subject": subject});
        if let Some(verified) = verified {
            body["verified"] = json!(verified);
        }
        self.send("POST", &format!("/identities/{id}/links"), body)
            .await
    }

    /// Signs in through the external account `subject`, as `name` when that
    /// creates an identity.
    async fn link_login(&self, subject: &str, name: &str) -> (StatusCode, Value) {
        let body = json!({
            "provider": "email",
            "subject": subject,
            "seed": {"identifier": name, "display_name": name},
        });
        self.send("POST", "/authenticate/link", body).await
    }
}

fn identity_of(login: &Value) -> &str {
    login["session"]["identity"]["id"].as_str().unwrap()
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn linking_again_without_verification_keeps_a_link_verified() {
    let s = Service::new().await;
    let id = s.identity("ada").await;
    let (status, linked) = s.link(&id, "ada@example.test", Some(true)).await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");

    for verified in [None, Some(false)] {
        let (status, again) = s.link(&id, "ada@example.test", verified).await;
        assert_eq!(status, StatusCode::CREATED, "{again}");
        assert!(again["verified_at"].is_string(), "{again}");
        let (status, login) = s.link_login("ada@example.test", "unused").await;
        assert_eq!(status, StatusCode::OK, "{login}");
        assert_eq!(identity_of(&login), id);
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn a_verified_link_replaces_only_an_unverified_one() {
    let s = Service::new().await;
    let (ada, bob) = (s.identity("ada").await, s.identity("bob").await);
    let password = Password::new(PASSWORD.to_string().into()).unwrap();
    let session = s
        .provider
        .authenticate_password("ada", &password)
        .await
        .unwrap();
    let links = |id: &str| {
        s.count(&format!(
            "SELECT count(*) FROM pyratite.identity_link WHERE identity_id = '{id}'"
        ))
    };

    // An unverified link holds the account against another unverified one.
    for subject in ["linked@example.test", "signed-up@example.test"] {
        assert_eq!(s.link(&ada, subject, None).await.0, StatusCode::CREATED);
        let (status, body) = s.link(&bob, subject, None).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }

    // Linking with verification takes it, for an identity that exists.
    let missing = uuid::Uuid::now_v7().to_string();
    let (status, body) = s.link(&missing, "linked@example.test", Some(true)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(links(&ada), 2);
    let (status, body) = s.link(&bob, "linked@example.test", Some(true)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["identity_id"], bob);
    let (status, login) = s.link_login("linked@example.test", "unused").await;
    assert_eq!(status, StatusCode::OK, "{login}");
    assert_eq!(identity_of(&login), bob);

    // So does signing in through the external account.
    let (status, login) = s.link_login("signed-up@example.test", "carol").await;
    assert_eq!(status, StatusCode::CREATED, "{login}");
    assert_eq!(login["session"]["identity"]["username"], "carol");

    // The other identity loses the links and nothing else.
    assert_eq!(links(&ada), 0);
    s.provider
        .verify_session(Some(session.token))
        .await
        .unwrap();

    // A verified link stays where it is.
    for verified in [None, Some(true)] {
        let (status, body) = s.link(&ada, "linked@example.test", verified).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }
    assert_eq!(links(&bob), 1);
}

/// One audit entry: its action, actor, subject and detail.
type Entry = (String, Value, Value, Option<Value>);

impl Service {
    /// The audit entries after the first `seen`.
    async fn new_entries(&self, seen: usize) -> Vec<Entry> {
        use diesel::{ExpressionMethods, QueryDsl};
        use diesel_async::RunQueryDsl;
        use pyratite_engine::schema::audit_log::dsl::*;
        let entries: Vec<Entry> = audit_log
            .order(id.asc())
            .select((action, actor, subject, detail))
            .load(&mut self.db.async_conn().await)
            .await
            .unwrap();
        entries.into_iter().skip(seen).collect()
    }

    /// Asserts that the only new entry is `action` by the service, about the
    /// identity `id`.
    async fn assert_entry(&self, seen: &mut usize, action: &str, id: Option<&str>) -> Entry {
        let entries = self.new_entries(*seen).await;
        *seen += entries.len();
        let [entry] = entries.as_slice() else {
            panic!("expected one {action} entry: {entries:?}");
        };
        assert_eq!(entry.0, action);
        assert_eq!(
            entry.1,
            json!({"type": "service", "id": self.id, "name": "shop"}),
            "{action}"
        );
        assert_eq!(entry.2["identity_id"], json!(id), "{action}: {}", entry.2);
        entry.clone()
    }

    async fn sign_in(&self, name: &str, password: &str) -> (StatusCode, Value) {
        let body = json!({"identifier": name, "password": password});
        self.send("POST", "/authenticate/password", body).await
    }

    /// Turns on TOTP; returns the authenticator and the time step of the code
    /// it used.
    async fn turn_on_totp(&self, id: &str, seen: &mut usize) -> (totp_rs::TOTP, u64) {
        let id = IdentityId::from_uuid(id.parse().unwrap());
        let engine = self.provider.engine();
        let secret = engine.begin_totp_enrollment(id).await.unwrap().secret_base32;
        let secret = totp_rs::Secret::Encoded(secret).to_bytes().unwrap();
        let totp =
            totp_rs::TOTP::new_unchecked(totp_rs::Algorithm::SHA1, 6, 1, 30, secret, None, "".into());
        let step = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() / 30;
        engine.confirm_totp(id, &totp.generate(step * 30)).await.unwrap();
        let entries = self.new_entries(*seen).await;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "totp_enrolled");
        assert_eq!(entries[0].1, json!({"type": "identity", "id": id}));
        *seen += 1;
        (totp, step)
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn actions_through_the_service_api_are_recorded_under_the_service() {
    let s = Service::new().await;
    let mut seen = 0;

    let ada = s.identity("ada").await;
    s.assert_entry(&mut seen, "register", Some(&ada)).await;
    let body = json!({"identifier": "bob", "password": PASSWORD, "display_name": "Bob"});
    let (status, bob) = s.send("POST", "/register-and-authenticate", body).await;
    assert_eq!(status, StatusCode::CREATED, "{bob}");
    let entry = s
        .assert_entry(&mut seen, "register_and_authenticate", Some(identity_of(&bob)))
        .await;
    assert_eq!(entry.2["session_id"], bob["session"]["id"]);

    let (status, login) = s.sign_in("ada", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{login}");
    let entry = s.assert_entry(&mut seen, "authenticate", Some(&ada)).await;
    assert_eq!(entry.2["session_id"], login["session"]["id"]);

    // Ending a session is recorded once, and never its token.
    for _ in 0..2 {
        let body = json!({"token": login["token"]});
        let (status, _) = s.send("POST", "/sessions/revoke", body).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    let entry = s.assert_entry(&mut seen, "revoke_session", Some(&ada)).await;
    assert_eq!(entry.2["session_id"], login["session"]["id"]);

    assert_eq!(s.sign_in("ada", PASSWORD).await.0, StatusCode::OK);
    s.assert_entry(&mut seen, "authenticate", Some(&ada)).await;
    let uri = format!("/identities/{ada}/revoke-sessions");
    assert_eq!(s.send("POST", &uri, json!({})).await.0, StatusCode::OK);
    let entry = s.assert_entry(&mut seen, "revoke_all_sessions", Some(&ada)).await;
    assert_eq!(entry.3, Some(json!({"sessions_revoked": 1})));

    let uri = format!("/identities/{ada}/profile");
    let (status, body) = s.send("PATCH", &uri, json!({"display_name": "Ada L."})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let entry = s.assert_entry(&mut seen, "update_profile", Some(&ada)).await;
    assert_eq!(entry.3, Some(json!({"fields": ["display_name"]})));

    assert_eq!(s.link(&ada, "ada@example.test", Some(true)).await.0, StatusCode::CREATED);
    let entry = s.assert_entry(&mut seen, "link_identity", Some(&ada)).await;
    assert_eq!(entry.2["verified"], true);
    assert_eq!(s.link_login("ada@example.test", "unused").await.0, StatusCode::OK);
    s.assert_entry(&mut seen, "authenticate_by_link", Some(&ada)).await;
    let (status, carol) = s.link_login("carol@example.test", "carol").await;
    assert_eq!(status, StatusCode::CREATED, "{carol}");
    s.assert_entry(&mut seen, "register_by_link", Some(identity_of(&carol))).await;
    let body = json!({"provider": "email", "subject": "ada@example.test"});
    let uri = format!("/identities/{ada}/links");
    assert_eq!(s.send("DELETE", &uri, body).await.0, StatusCode::NO_CONTENT);
    s.assert_entry(&mut seen, "unlink_identity", Some(&ada)).await;

    // The code step completes the same login.
    let (totp, step) = s.turn_on_totp(&ada, &mut seen).await;
    let (_, pending) = s.sign_in("ada", PASSWORD).await;
    assert_eq!(pending["error"], "totp_required");
    let body = json!({"login_token": pending["login_token"], "code": totp.generate((step + 1) * 30)});
    let (status, login) = s.send("POST", "/authenticate/totp", body).await;
    assert_eq!(status, StatusCode::OK, "{login}");
    let entry = s.assert_entry(&mut seen, "authenticate", Some(&ada)).await;
    assert_eq!(entry.3, Some(json!({"factors": ["password", "totp"]})));
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn failed_logins_through_a_service_are_recorded_up_to_a_limit() {
    let s = Service::new().await;
    let engine = s.provider.engine();
    let mut seen = 0;
    let ada = s.identity("ada").await;
    s.assert_entry(&mut seen, "register", Some(&ada)).await;
    let failed = |factor: &str, reason: &str| Some(json!({"factor": factor, "reason": reason}));

    assert_eq!(s.sign_in("ada", "not the password").await.0, StatusCode::UNAUTHORIZED);
    let entry = s.assert_entry(&mut seen, "authenticate_failed", Some(&ada)).await;
    assert_eq!(entry.3, failed("password", "invalid_credentials"));
    // No account: the entry does not repeat what was typed as the name.
    let typed = "hunter2-hunter2";
    assert_eq!(s.sign_in(typed, "not the password").await.0, StatusCode::UNAUTHORIZED);
    let entry = s.assert_entry(&mut seen, "authenticate_failed", None).await;
    assert_eq!(entry.2, json!({"identity_id": null}));
    assert_eq!(entry.3, failed("password", "invalid_credentials"));

    // A correct password still waiting for its code has not failed.
    s.turn_on_totp(&ada, &mut seen).await;
    let (_, pending) = s.sign_in("ada", PASSWORD).await;
    let body = json!({"login_token": pending["login_token"], "code": "wrong"});
    assert_eq!(s.send("POST", "/authenticate/totp", body).await.0, StatusCode::UNAUTHORIZED);
    let entry = s.assert_entry(&mut seen, "authenticate_failed", Some(&ada)).await;
    assert_eq!(entry.3, failed("totp", "invalid_credentials"));

    assert_eq!(s.link(&ada, "ada@example.test", Some(true)).await.0, StatusCode::CREATED);
    s.assert_entry(&mut seen, "link_identity", Some(&ada)).await;
    let id = IdentityId::from_uuid(ada.parse().unwrap());
    engine.set_identity_state(id, IdentityState::Disabled).await.unwrap();
    assert_ne!(s.link_login("ada@example.test", "unused").await.0, StatusCode::OK);
    let entry = s.assert_entry(&mut seen, "authenticate_failed", Some(&ada)).await;
    assert_eq!(entry.3, failed("link", "identity_disabled"));

    // Four of the service's 500 entries are used. The last says it is.
    let caller = DirectCaller::Service(s.id.parse().unwrap());
    let fail = async || {
        engine
            .audit_failed_login(caller, None, "password", &AuthError::InvalidCredentials)
            .await
            .unwrap()
    };
    for _ in 4..500 {
        fail().await;
    }
    let entries = s.new_entries(seen).await;
    assert_eq!(entries.len(), 496);
    let marked = |e: &&Entry| e.3.as_ref().unwrap()["limit_reached"] == true;
    assert_eq!(entries.iter().filter(marked).count(), 1);
    assert!(marked(&entries.last().unwrap()));
    seen += entries.len();
    fail().await;
    assert_eq!(s.sign_in("nobody", "not the password").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(s.new_entries(seen).await, []);
    // What succeeds is still recorded.
    let bob = s.identity("bob").await;
    s.assert_entry(&mut seen, "register", Some(&bob)).await;
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn the_embedded_provider_records_revocations_and_profile_updates() {
    let s = Service::new().await;
    let ada = s.identity("ada").await;
    let id = IdentityId::from_uuid(ada.parse().unwrap());
    let password = Password::new(PASSWORD.to_string().into()).unwrap();
    let login = s.provider.authenticate_password("ada", &password).await.unwrap();
    // Two entries so far: the registration and the login.

    s.provider.revoke_session(&login.token).await.unwrap();
    s.provider.revoke_all_sessions(id).await.unwrap();
    let patch = ProfilePatch {
        display_name: None,
        avatar_url: Some(None),
    };
    s.provider.update_profile(id, patch).await.unwrap();

    let entries = s.new_entries(2).await;
    let expected = [
        ("revoke_session", json!({"caller": "provider"})),
        ("revoke_all_sessions", json!({"caller": "provider", "sessions_revoked": 0})),
        ("update_profile", json!({"caller": "provider", "fields": ["avatar_url"]})),
    ];
    assert_eq!(entries.len(), expected.len(), "{entries:?}");
    for (entry, (action, detail)) in entries.iter().zip(expected) {
        assert_eq!(entry.0, action);
        assert_eq!(entry.1, json!({"type": "identity", "id": ada}));
        assert_eq!(entry.2["identity_id"], ada);
        assert_eq!(entry.3, Some(detail));
    }
}

#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires PostgreSQL with CREATE DATABASE"
)]
async fn failed_audit_rolls_back_account_changes() {
    let s = Service::new().await;
    let ada = s.identity("ada").await;
    let id = IdentityId::from_uuid(ada.parse().unwrap());
    let (_, login) = s.sign_in("ada", PASSWORD).await;
    let token = pyratite_engine::SessionToken::from_raw(login["token"].as_str().unwrap()).unwrap();
    assert_eq!(
        s.link(&ada, "existing", Some(true)).await.0,
        StatusCode::CREATED
    );

    // Only the final write fails. Neither API should expose partial changes.
    s.sql("ALTER TABLE pyratite.audit_log RENAME TO audit_log_away");
    let failed = StatusCode::INTERNAL_SERVER_ERROR;
    assert_eq!(s.register("new-user").await.0, failed);
    let signup = json!({"identifier": "bob", "password": PASSWORD, "display_name": "Bob"});
    assert_eq!(
        s.send("POST", "/register-and-authenticate", signup).await.0,
        failed
    );
    assert_eq!(s.link_login("new-link", "carol").await.0, failed);
    assert_eq!(s.link_login("existing", "ignored").await.0, failed);
    assert_eq!(s.count("SELECT count(*) FROM pyratite.identity"), 1);
    assert_eq!(s.count("SELECT count(*) FROM pyratite.session"), 1);

    let links = format!("/identities/{ada}/links");
    let body = json!({"provider": "email", "subject": "existing"});
    assert_eq!(s.send("DELETE", &links, body).await.0, failed);
    assert_eq!(s.link(&ada, "other", Some(true)).await.0, failed);
    let remaining = s.provider.identity_links(id).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].subject, "existing");

    let profile = format!("/identities/{ada}/profile");
    let patch = json!({"display_name": "New", "avatar_url": "https://example.org/avatar"});
    assert_eq!(s.send("PATCH", &profile, patch).await.0, failed);
    let original = s.provider.identity(id).await.unwrap();
    assert_eq!(original.display_name, "ada");
    assert!(original.avatar_url.is_none());

    let body = json!({"token": login["token"]});
    assert_eq!(
        s.send("POST", "/sessions/revoke", body.clone()).await.0,
        failed
    );
    let all = format!("/identities/{ada}/revoke-sessions");
    assert_eq!(s.send("POST", &all, json!({})).await.0, failed);
    assert!(s.provider.revoke_session(&token).await.is_err());
    assert!(s.provider.revoke_all_sessions(id).await.is_err());
    s.provider.engine().verify_session(&token).await.unwrap();

    s.sql("ALTER TABLE pyratite.audit_log_away RENAME TO audit_log");
    let mut seen = s.new_entries(0).await.len();
    assert_eq!(
        s.send("POST", "/sessions/revoke", body).await.0,
        StatusCode::NO_CONTENT
    );
    s.assert_entry(&mut seen, "revoke_session", Some(&ada))
        .await;
}
