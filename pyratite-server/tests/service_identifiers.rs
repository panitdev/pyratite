//! DATABASE_URL=postgres://pyratite_test@127.0.0.1:55449/postgres cargo test -p pyratite-server --test service_identifiers -- --ignored
//! cargo test -p pyratite-server --no-default-features --features sqlite --test service_identifiers

#[path = "../../pyratite-engine/tests/support/test_db.rs"]
mod test_db;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use pyratite::router::{EngineRateLimiter, RateLimitConfig};
use pyratite::{EmbeddedConfig, EmbeddedProvider};
use pyratite_engine::{Password, ServiceToken, Username};
use pyratite_server::api::{AppState, service_v1};
use tower::ServiceExt;
use uuid::Uuid;

async fn request(app: &Router, token: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    let body = match body {
        Some(body) => {
            req = req
                .method("POST")
                .header("content-type", "application/json");
            Body::from(body.to_string())
        }
        None => Body::empty(),
    };
    let response = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes))),
    )
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn service_identifiers_are_scoped_and_legacy_username_requests_fail() {
    let db = test_db::TestDb::new();
    let url = db.url();
    let provider = Arc::new(
        EmbeddedProvider::new(EmbeddedConfig {
            database_url: url.clone().into(),
            pepper: "test-pepper".to_string().into(),
            session_ttl: Duration::from_secs(3600),
            bare_identifier_directory: None,
            dev: false,
        })
        .await
        .unwrap(),
    );
    let engine = provider.engine();
    let open = engine.list_directories().await.unwrap()[0].id;
    let managed = Uuid::now_v7();
    let pending = Uuid::now_v7();
    let mut conn = db.conn();
    test_db::exec(&mut conn, &format!("INSERT INTO pyratite.directory (id, kind, name_policy) VALUES ('{managed}', 'managed', 'dotted'), ('{pending}', 'managed', 'slug')"));
    for (id, domain, verified) in [
        (open, "open.test", true),
        (managed, "bücher.test", true),
        (pending, "pending.test", false),
    ] {
        engine.attach_domain(id, domain, verified).await.unwrap();
        let identity = engine
            .create_identity(id, &Username::new("alice").unwrap(), "Alice")
            .await
            .unwrap();
        engine
            .set_password(
                identity.id,
                &Password::new(format!("password for {domain}").into()).unwrap(),
            )
            .await
            .unwrap();
    }
    let token = ServiceToken::generate();
    engine
        .create_service(
            "test",
            token.hash(),
            vec!["identity_read".into(), "direct_auth".into()],
            vec![],
        )
        .await
        .unwrap();
    // This fixture exercises many registrations through one legacy caller.
    let mut config = RateLimitConfig::default();
    config.register.max_attempts = 20;
    let limiter = Arc::new(EngineRateLimiter::new(engine.clone(), config));
    let app = service_v1::router_with_limiter(
        Arc::new(AppState {
            engine: engine.clone(),
            provider: provider.clone(),
            oauth_access_ttl: None,
            bare_identifier_directory: Some(open),
        }),
        limiter,
    );
    let token = token.expose_secret();
    for (directory, identifier) in [
        (open, "ALICE@OPEN.TEST"),
        (managed, "alice@xn--bcher-kva.test"),
        (open, "alice"),
    ] {
        let (status, identity) = request(
            &app,
            token,
            &format!("/identities?identifier={identifier}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{identity}");
        assert_eq!(identity["directory_id"], directory.to_string());
        let (status, explicit) = request(
            &app,
            token,
            &format!("/identities?directory_id={directory}&username=alice"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(identity["id"], explicit["id"]);
    }
    for query in [
        "username=alice".to_string(),
        "identifier=alice&username=alice".into(),
        format!("directory_id={open}"),
        String::new(),
    ] {
        assert_eq!(
            request(&app, token, &format!("/identities?{query}"), None)
                .await
                .0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    for identifier in [
        "alice@pending.test",
        "alice@missing.test",
        "missing@open.test",
        "admin@open.test",
    ] {
        assert_eq!(
            request(
                &app,
                token,
                &format!("/identities?identifier={identifier}"),
                None
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        let (status, body) = request(
            &app,
            token,
            "/authenticate/password",
            Some(json!({"identifier":identifier, "password":"password for pending.test"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "invalid_credentials");
    }
    for (directory, identifier, password) in [
        (open, "alice", "password for open.test"),
        (managed, "ALICE@BÜCHER.test", "password for bücher.test"),
    ] {
        let (status, body) = request(
            &app,
            token,
            "/authenticate/password",
            Some(json!({"identifier":identifier,"password":password})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["session"]["identity"]["directory_id"],
            directory.to_string()
        );
        assert!(body["token"].as_str().is_some());
    }
    assert_eq!(
        request(
            &app,
            token,
            "/authenticate/password",
            Some(json!({"identifier":"alice@open.test","password":"password for bücher.test"}))
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    for endpoint in [
        "/register",
        "/register-and-authenticate",
        "/authenticate/password",
    ] {
        assert_eq!(
            request(
                &app,
                token,
                endpoint,
                Some(
                    json!({"username":"alice", "password":"test password", "display_name":"Alice"})
                )
            )
            .await
            .0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    for endpoint in ["/register", "/register-and-authenticate"] {
        for (directory, domain) in [(open, "open.test"), (managed, "bücher.test")] {
            let name = if endpoint == "/register" {
                "newuser"
            } else {
                "jane"
            };
            let (status, body) = request(&app, token, endpoint, Some(json!({"identifier":format!("{name}@{domain}"),"password":"signup password", "display_name":"New user"}))).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            let identity = if endpoint == "/register" {
                &body
            } else {
                &body["session"]["identity"]
            };
            assert_eq!(identity["directory_id"], directory.to_string());
            assert_eq!(identity["username"], name);
        }
        for domain in ["pending.test", "missing.test"] {
            assert_eq!(request(&app, token, endpoint, Some(json!({"identifier":format!("newuser@{domain}"),"password":"signup password", "display_name":"New"}))).await.0, StatusCode::NOT_FOUND);
        }
        assert_eq!(request(&app, token, endpoint, Some(json!({"identifier":"alice@open.test","password":"signup password", "display_name":"New"}))).await.0, StatusCode::CONFLICT);
    }
    // Service capabilities keep their existing meaning; neither grant implies the other.
    for grants in [
        vec![],
        vec!["identity_read"],
        vec!["direct_auth"],
        vec!["identity_write"],
    ] {
        let service = ServiceToken::generate();
        engine
            .create_service(
                &Uuid::now_v7().to_string(),
                service.hash(),
                grants.iter().map(|s| s.to_string()).collect(),
                vec![],
            )
            .await
            .unwrap();
        assert_eq!(
            request(
                &app,
                service.expose_secret(),
                "/identities?identifier=alice",
                None
            )
            .await
            .0,
            if grants.contains(&"identity_read") {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            }
        );
        for endpoint in [
            "/register",
            "/register-and-authenticate",
            "/authenticate/password",
        ] {
            let (status, _) = request(&app, service.expose_secret(), endpoint, Some(json!({"identifier":"alice@open.test", "password":"password for open.test", "display_name":"Alice"}))).await;
            assert_eq!(
                status,
                if grants.contains(&"direct_auth") {
                    if endpoint == "/authenticate/password" {
                        StatusCode::OK
                    } else {
                        StatusCode::CONFLICT
                    }
                } else {
                    StatusCode::FORBIDDEN
                }
            );
        }
    }
    let disabled = service_v1::router(Arc::new(AppState {
        engine,
        provider,
        oauth_access_ttl: None,
        bare_identifier_directory: None,
    }));
    assert_eq!(
        request(&disabled, token, "/identities?identifier=alice", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(
            &disabled,
            token,
            "/authenticate/password",
            Some(json!({"identifier":"alice","password":"password for open.test"}))
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires PostgreSQL with CREATE DATABASE"
)]
async fn direct_auth_limits_clients_accounts_and_legacy_services() {
    let db = test_db::TestDb::new();
    let provider = Arc::new(
        EmbeddedProvider::new(EmbeddedConfig {
            database_url: db.url().into(),
            pepper: "test-pepper".to_string().into(),
            session_ttl: Duration::from_secs(3600),
            bare_identifier_directory: None,
            dev: false,
        })
        .await
        .unwrap(),
    );
    let engine = provider.engine();
    let open = engine.list_directories().await.unwrap()[0].id;
    engine.attach_domain(open, "open.test", true).await.unwrap();
    let token = ServiceToken::generate();
    engine
        .create_service("test", token.hash(), vec!["direct_auth".into()], vec![])
        .await
        .unwrap();
    let policy = pyratite::router::RateLimitPolicy {
        window: Duration::from_secs(86400 * 365),
        max_attempts: 1,
    };
    let config = RateLimitConfig {
        authenticate: policy,
        authenticate_address: policy,
        authenticate_account: policy,
        register: policy,
        ..Default::default()
    };
    let limiter = Arc::new(EngineRateLimiter::new(engine.clone(), config));
    let app = service_v1::router_with_limiter(
        Arc::new(AppState {
            engine,
            provider,
            oauth_access_ttl: None,
            bare_identifier_directory: Some(open),
        }),
        limiter,
    );

    let attempt = |path: &str, identifier: &str, ips: &[&str]| {
        let mut req = Request::post(path)
            .header("authorization", format!("Bearer {}", token.expose_secret()))
            .header("content-type", "application/json")
            .header(
                "x-forwarded-for",
                if identifier == "charlie" {
                    "192.0.2.8"
                } else {
                    "192.0.2.9"
                },
            );
        for ip in ips {
            req = req.header(pyratite::CLIENT_IP_HEADER, *ip);
        }
        let body =
            json!({"identifier":identifier, "password":"test secret", "display_name":"Test"});
        let response = app
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap());
        async move {
            let response = response.await.unwrap();
            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
                let error: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(error["error"], "rate_limited");
                assert!(error["retry_after"].as_u64().unwrap() > 0);
            }
            status
        }
    };
    let login = "/authenticate/password";
    let first = &["192.0.2.1"];
    let second = &["2001:db8::1"];
    let limited = StatusCode::TOO_MANY_REQUESTS;
    assert_eq!(
        attempt(login, "alice", &["bad"]).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        attempt(login, "alice", &["192.0.2.1", "192.0.2.2"]).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        attempt(login, "alice", first).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(attempt(login, "bob", &["::ffff:192.0.2.1"]).await, limited);
    assert_eq!(attempt(login, "ALICE@open.test", second).await, limited);
    assert_eq!(
        attempt(login, "bob", &["192.0.2.3"]).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        attempt(login, "nobody@missing.test", &[]).await,
        StatusCode::UNAUTHORIZED
    );
    // Without an address, a service has 20 times the limit of one.
    assert_eq!(attempt(login, "charlie", &[]).await, StatusCode::UNAUTHORIZED);
    for _ in 0..20 {
        assert_eq!(
            attempt("/register", "new@missing.test", &[]).await,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(attempt("/register", "new@missing.test", &[]).await, limited);
    assert_eq!(
        attempt("/register", "new@missing.test", first).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        attempt("/register-and-authenticate", "new", first).await,
        limited
    );
}
