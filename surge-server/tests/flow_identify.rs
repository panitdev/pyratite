//! DATABASE_URL=postgres://surge_test@127.0.0.1:55444/postgres cargo test -p surge-server --test flow_identify -- --ignored
// PostgreSQL only until the SQLite test harness lands (surge-xkl, phase 3).
#![cfg(feature = "postgres")]
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use diesel::{Connection, PgConnection, connection::SimpleConnection};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use surge::{
    AuthProvider, EmbeddedConfig, EmbeddedProvider,
    router::{BrowserRouterConfig, RateLimiter},
};
use surge_engine::{AuthError, Engine, Password, Username};
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Default)]
struct Limits(Mutex<Vec<String>>);
#[async_trait::async_trait]
impl RateLimiter for Limits {
    async fn check(
        &self,
        _: &str,
        _: &str,
        _: Option<std::net::IpAddr>,
        key: Option<&str>,
    ) -> Result<(), AuthError> {
        if let Some(key) = key {
            self.0.lock().unwrap().push(key.to_owned());
        }
        Ok(())
    }
}
struct Harness {
    app: Router,
    engine: Arc<Engine>,
    conn: PgConnection,
    admin: PgConnection,
    name: String,
    open: Uuid,
    managed: Uuid,
    unverified: Uuid,
    limits: Arc<Limits>,
    provider: Arc<EmbeddedProvider>,
}
impl Drop for Harness {
    fn drop(&mut self) {
        self.admin
            .batch_execute(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
            .unwrap();
    }
}
fn router(
    provider: &Arc<EmbeddedProvider>,
    limits: &Arc<Limits>,
    bare_identifier_directory: Option<Uuid>,
) -> Router {
    Arc::clone(provider).browser_router(BrowserRouterConfig {
        cookie_domain: "test".into(),
        session_ttl: Duration::from_secs(3600),
        auth_ui_origin: "https://auth.test".into(),
        session_cors_origins: vec![],
        browser_public_origin: None,
        rate_limiter: Some(limits.clone()),
        return_origins: None,
        bare_identifier_directory,
        factor_policy: None,
        allow_inline: Some(true),
        multi_account: false,
        oauth_as: None,
        maintenance_interval: Some(Duration::ZERO),
    })
}
impl Harness {
    async fn new() -> Self {
        let base = std::env::var("DATABASE_URL").unwrap();
        let mut admin = PgConnection::establish(&base).unwrap();
        let name = format!("surge_flows_{}", Uuid::now_v7().simple());
        admin
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .unwrap();
        let mut url = url::Url::parse(&base).unwrap();
        url.set_path(&format!("/{name}"));
        let provider = Arc::new(
            EmbeddedProvider::new(EmbeddedConfig {
                database_url: url.to_string().into(),
                pepper: "flow-test-pepper".to_string().into(),
                session_ttl: Duration::from_secs(3600),
                bare_identifier_directory: None,
            })
            .await
            .unwrap(),
        );
        let engine = provider.engine();
        let open = engine.list_directories().await.unwrap()[0].id;
        let managed = Uuid::now_v7();
        let unverified = Uuid::now_v7();
        let mut conn = PgConnection::establish(url.as_str()).unwrap();
        conn.batch_execute(&format!("INSERT INTO surge.directory (id, kind) VALUES ('{managed}', 'managed'), ('{unverified}', 'managed')")).unwrap();
        for (directory, domain, verified) in [
            (open, "open.test", true),
            (managed, "managed.test", true),
            (unverified, "pending.test", false),
        ] {
            engine
                .attach_domain(directory, domain, verified)
                .await
                .unwrap();
            let id = engine
                .create_identity(directory, &Username::new("alice").unwrap(), "Alice")
                .await
                .unwrap()
                .id;
            engine
                .set_password(
                    id,
                    &Password::new(format!("password for {domain}").into()).unwrap(),
                )
                .await
                .unwrap();
        }
        let limits = Arc::new(Limits::default());
        let app = router(&provider, &limits, Some(open));
        Self {
            app,
            engine,
            conn,
            admin,
            name,
            open,
            managed,
            unverified,
            limits,
            provider,
        }
    }
    /// The same database behind a router with another bare-identifier binding.
    fn router(&self, bare_identifier_directory: Option<Uuid>) -> Router {
        router(&self.provider, &self.limits, bare_identifier_directory)
    }
    async fn flow(&self) -> surge_engine::FlowInfo {
        self.engine.create_login_flow(None).await.unwrap()
    }
    async fn post(
        &self,
        flow: &surge_engine::FlowInfo,
        step: &str,
        mut body: Value,
    ) -> (StatusCode, Value) {
        body["csrf_token"] = json!(flow.csrf_token);
        self.request(flow, step, body).await
    }
    async fn request(
        &self,
        flow: &surge_engine::FlowInfo,
        step: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(format!("/v1/flows/{}/{step}", flow.id))
                    .header("origin", "https://auth.test")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        if status.is_success() {
            assert_eq!(response.headers()["cache-control"], "no-store");
        }
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }
    async fn identify(&self, identifier: &str) -> surge_engine::FlowInfo {
        let flow = self.flow().await;
        assert_eq!(
            self.post(&flow, "identify", json!({"identifier": identifier}))
                .await
                .0,
            StatusCode::OK
        );
        flow
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn identify_conceals_account_and_domain_existence() {
    let h = Harness::new().await;
    for identifier in [
        "alice@open.test",
        "absent@open.test",
        "alice@unknown.test",
        "alice@pending.test",
        "absent@pending.test",
        "alice",
        "absent",
        "bad@@input",
    ] {
        let flow = h.flow().await;
        let start = tokio::time::Instant::now();
        let (status, body) = h
            .post(&flow, "identify", json!({"identifier":identifier}))
            .await;
        let elapsed = start.elapsed();
        assert_eq!(status, StatusCode::OK);
        // A bare name is shown at its directory's primary domain.
        let display = if identifier.contains('@') {
            identifier.to_owned()
        } else {
            format!("{identifier}@open.test")
        };
        assert_eq!(
            body,
            json!({"next":"password", "identifier_display":display})
        );
        assert!(
            elapsed >= Duration::from_millis(20),
            "{identifier}: {elapsed:?}"
        );
        // No identity lookup or identity UUID is stored at the identify step.
        let bound = h.engine.get_login_flow(&flow.id).await.unwrap();
        assert!(bound.identity_id.is_none());
        assert!(bound.username.is_some());
        if identifier.contains("unknown") || identifier.contains("pending") {
            assert!(bound.directory_id.is_none());
        }
    }
    // Competing identifiers cannot replace a binding, even concurrently.
    let race = h.flow().await;
    let (a, b) = tokio::join!(
        h.post(&race, "identify", json!({"identifier":"alice@open.test"})),
        h.post(
            &race,
            "identify",
            json!({"identifier":"alice@managed.test"})
        ),
    );
    assert_eq!(
        [a.0, b.0]
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1
    );
    let bound = h.engine.get_login_flow(&race.id).await.unwrap();
    assert_eq!(
        bound.directory_id,
        Some(if a.0 == StatusCode::OK {
            h.open
        } else {
            h.managed
        })
    );
    // A bare identifier is disabled when deployment policy is None.
    let flow = h.flow().await;
    h.engine
        .identify_login_flow(&flow.id, &flow.csrf_token, "alice", None)
        .await
        .unwrap();
    assert!(
        h.engine
            .get_login_flow(&flow.id)
            .await
            .unwrap()
            .directory_id
            .is_none()
    );
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn credentials_and_signup_use_only_the_immutable_binding() {
    let mut h = Harness::new().await;
    for step in ["password", "passphrase", "recover", "register"] {
        let flow = h.flow().await;
        let (status, body) = h.post(&flow, step, json!({"username":"alice", "password":"password for open.test", "passphrase":"absent", "new_password":"replacement password", "display_name":"Alice"})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{step}: {body}");
        assert_eq!(body["error"], "invalid_token");
    }
    let flow = h.identify("ALICE@MANAGED.test").await;
    assert_eq!(
        h.post(&flow, "identify", json!({"identifier":"alice@open.test"}))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.post(
            &flow,
            "password",
            json!({"username":"alice@open.test", "password":"password for open.test"})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, body) = h
        .post(
            &flow,
            "password",
            json!({"username":"someone-else", "password":"password for managed.test"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["session"]["identity"]["directory_id"],
        h.managed.to_string()
    );
    assert!(
        h.limits
            .0
            .lock()
            .unwrap()
            .contains(&format!("{}:alice", h.managed))
    );
    for identifier in ["alice@unknown.test", "alice@pending.test"] {
        let flow = h.identify(identifier).await;
        assert_eq!(
            h.post(
                &flow,
                "password",
                json!({"password":"password for pending.test"})
            )
            .await
            .1["error"],
            "invalid_credentials"
        );
    }
    let managed_identity = h
        .engine
        .get_identity_by_username(h.managed, &Username::new("alice").unwrap())
        .await
        .unwrap();
    let phrase = h
        .engine
        .begin_passphrase_enrollment(managed_identity.id)
        .await
        .unwrap();
    h.engine
        .confirm_passphrase(managed_identity.id, &phrase)
        .await
        .unwrap();
    let wrong_tenant = h.identify("alice@open.test").await;
    assert_eq!(
        h.post(&wrong_tenant, "passphrase", json!({"passphrase":phrase}))
            .await
            .1["error"],
        "invalid_credentials"
    );
    let flow = h.identify("alice@managed.test").await;
    assert_eq!(
        h.post(&flow, "passphrase", json!({"passphrase":phrase}))
            .await
            .0,
        StatusCode::OK
    );
    let flow = h.identify("alice@managed.test").await;
    assert_eq!(
        h.post(
            &flow,
            "recover",
            json!({"passphrase":phrase, "new_password":"replacement managed password"})
        )
        .await
        .0,
        StatusCode::OK
    );
    for identifier in [
        "newname@managed.test",
        "newname@unknown.test",
        "newname@pending.test",
    ] {
        let flow = h.identify(identifier).await;
        let (status, body) = h
            .post(
                &flow,
                "register",
                json!({"password":"signup test password", "display_name":"New"}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "signup_not_allowed");
    }
    let flow = h.identify("newname@open.test").await;
    let (status, body) = h
        .post(
            &flow,
            "register",
            json!({"username":"injected", "password":"signup test password"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["session"]["identity"]["username"], "newname");
    let flow = h.identify("newname@open.test").await;
    assert_eq!(
        h.post(
            &flow,
            "register",
            json!({"password":"signup test password"})
        )
        .await
        .1["error"],
        "username_taken"
    );
    // A valid proof from another tenant is rejected again at completion.
    let flow = h.identify("alice@managed.test").await;
    let (_, proof) = h
        .engine
        .verify_login_password_in_directory(
            Some(h.open),
            &Username::new("alice").unwrap(),
            &Password::new("password for open.test".to_string().into()).unwrap(),
        )
        .await
        .unwrap();
    assert!(matches!(
        h.engine
            .finish_login_flow(
                &flow.id,
                &flow.csrf_token,
                None,
                None,
                false,
                surge_engine::VerifiedLogin::Password(proof),
                "authenticate",
                None
            )
            .await,
        Err(AuthError::InvalidCredentials)
    ));
    let flow = h.identify("another@open.test").await;
    h.conn
        .batch_execute(&format!(
            "UPDATE surge.directory SET signup_policy='admin_only' WHERE id='{}'",
            h.open
        ))
        .unwrap();
    assert_eq!(
        h.post(
            &flow,
            "register",
            json!({"password":"signup test password", "display_name":"Another"})
        )
        .await
        .1["error"],
        "signup_not_allowed"
    );
    // CSRF and expiry are checked before an identifier can be bound.
    let flow = h.flow().await;
    assert_eq!(
        h.request(
            &flow,
            "identify",
            json!({"identifier":"alice", "csrf_token":"wrong"})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    h.conn
        .batch_execute(&format!(
            "UPDATE surge.login_flow SET expires_at=now()-interval '1 minute' WHERE id='{}'",
            flow.id
        ))
        .unwrap();
    assert_eq!(
        h.post(&flow, "identify", json!({"identifier":"alice"}))
            .await
            .1["error"],
        "session_expired"
    );
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires Postgres with CREATE DATABASE via DATABASE_URL")]
async fn registration_metadata_tracks_directory_policy_without_restart() {
    let h = Harness::new().await;
    let flow = h.flow().await;
    for (policy, enabled) in [
        ("self_service", true),
        ("admin_only", false),
        ("invite_only", false),
        ("self_service", true),
    ] {
        h.engine
            .update_directory(h.open, None, Some(policy))
            .await
            .unwrap();
        let response = h
            .app
            .clone()
            .oneshot(
                Request::get(format!("/v1/flows/{}", flow.id))
                    .header("origin", "https://auth.test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(body["registration_enabled"], enabled, "{policy}");
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn get_flow_returns_the_stored_return_to() {
    let h = Harness::new().await;
    let hosted = h
        .engine
        .create_login_flow(Some("https://app.test/after?x=1"))
        .await
        .unwrap();
    let inline = h.flow().await;
    for (flow, expected) in [
        (&hosted, json!("https://app.test/after?x=1")),
        (&inline, Value::Null),
    ] {
        let response = h
            .app
            .clone()
            .oneshot(
                Request::get(format!("/v1/flows/{}", flow.id))
                    .header("origin", "https://auth.test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(body["return_to"], expected);
        assert!(body.as_object().unwrap().contains_key("return_to"));
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn bare_identify_displays_the_directory_primary_domain() {
    let h = Harness::new().await;
    // Known and unknown bare names get the same body apart from the name.
    let mut bodies = Vec::new();
    for identifier in ["Alice", "absent"] {
        let flow = h.flow().await;
        let start = tokio::time::Instant::now();
        let (status, body) = h
            .post(&flow, "identify", json!({"identifier":identifier}))
            .await;
        assert!(start.elapsed() >= Duration::from_millis(20));
        assert_eq!(status, StatusCode::OK);
        bodies.push(body);
    }
    assert_eq!(
        bodies[0],
        json!({"next":"password", "identifier_display":"alice@open.test"})
    );
    assert_eq!(
        bodies[1],
        json!({"next":"password", "identifier_display":"absent@open.test"})
    );
    // A directory without a primary domain (its only claim is unverified),
    // a missing directory, and disabled bare sign-in all keep the bare name.
    for (directory, name) in [
        (Some(h.unverified), "Alice"),
        (Some(h.unverified), "absent"),
        (Some(Uuid::now_v7()), "alice"),
        (None, "alice"),
    ] {
        let flow = h.flow().await;
        let display = h
            .engine
            .identify_login_flow(&flow.id, &flow.csrf_token, name, directory)
            .await
            .unwrap();
        assert_eq!(display, name.to_ascii_lowercase(), "{directory:?} {name}");
    }
    // Repeating identify returns the same display, and a rebound flow is
    // still rejected rather than leaking another directory's domain.
    let flow = h.identify("alice").await;
    assert_eq!(
        h.post(&flow, "identify", json!({"identifier":"alice"}))
            .await,
        (
            StatusCode::OK,
            json!({"next":"password", "identifier_display":"alice@open.test"})
        )
    );
    assert_eq!(
        h.post(
            &flow,
            "identify",
            json!({"identifier":"alice@managed.test"})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
}

async fn get_registration(app: &Router) -> Value {
    let response = app
        .clone()
        .oneshot(
            Request::get("/v1/registration")
                .header("origin", "https://auth.test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(
        response.headers()["access-control-allow-origin"],
        "https://auth.test"
    );
    serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap()
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn registration_reports_the_signup_directory_and_its_domain() {
    let h = Harness::new().await;
    // The open directory signs up into its verified primary domain.
    assert_eq!(
        get_registration(&h.app).await,
        json!({"enabled": true, "domain": "open.test"})
    );
    // A closed policy keeps the domain but disables registration, and the
    // change shows without a restart.
    h.engine
        .update_directory(h.open, None, Some("admin_only"))
        .await
        .unwrap();
    assert_eq!(
        get_registration(&h.app).await,
        json!({"enabled": false, "domain": "open.test"})
    );
    // A directory whose only claim is unverified has no domain to offer.
    h.engine
        .update_directory(h.unverified, None, Some("self_service"))
        .await
        .unwrap();
    assert_eq!(
        get_registration(&h.router(Some(h.unverified))).await,
        json!({"enabled": true, "domain": null})
    );
    // Disabled bare-name sign-in and a missing directory both report closed.
    for directory in [None, Some(Uuid::now_v7())] {
        assert_eq!(
            get_registration(&h.router(directory)).await,
            json!({"enabled": false, "domain": null}),
            "{directory:?}"
        );
    }
}
