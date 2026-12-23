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
