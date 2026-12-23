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
use pyratite::{AuthProvider, EmbeddedConfig, EmbeddedProvider, RegisterRequest};
use pyratite_engine::{DEFAULT_DIRECTORY_ID, Password, ServiceToken};
use pyratite_server::api::{AppState, service_v1};
use serde_json::{Value, json};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";

struct Service {
    db: test_db::TestDb,
    provider: Arc<EmbeddedProvider>,
    app: Router,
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
        engine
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
