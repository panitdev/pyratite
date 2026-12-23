//! End-to-end tests for the trusted-proxy boundary on the browser
//! perimeter.
//!
//! A `RemoteProvider` reverse-proxies browser traffic here, so every
//! request arrives from the service's address rather than the end user's.
//! The proxy states the real address in `X-Pyratite-Client-Ip` and proves it
//! may with a `browser_proxy` service token. These tests pin the two
//! halves of that: an unbacked claim is refused, and a backed one is
//! honoured.
//!
//! Real end-to-end tests. On PostgreSQL they run against `DATABASE_URL` and
//! are `#[ignore]`d by default so a plain `cargo test` never touches a
//! database:
//!
//!   DATABASE_URL=postgres://localhost/pyratite_canary_test \
//!     cargo test -p pyratite-server --test trusted_proxy -- --ignored
//!
//! On SQLite each test uses its own temporary database file:
//!
//!   cargo test -p pyratite-server --no-default-features --features sqlite --test trusted_proxy

#[path = "../../pyratite-engine/tests/support/test_db.rs"]
mod test_db;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use secrecy::SecretString;
use tower::ServiceExt;

use pyratite::{EmbeddedConfig, EmbeddedProvider};
use pyratite_server::config::ServerConfig;

const AUTH_UI_ORIGIN: &str = "https://auth.proxy.test";
const RETURN_ORIGIN: &str = "https://app.proxy.test";

const CLIENT_IP_HEADER: &str = "x-pyratite-client-ip";
const SERVICE_TOKEN_HEADER: &str = "x-pyratite-service-token";

struct Tokens {
    /// Carries `browser_proxy`.
    proxy: String,
    /// Valid, but for a service with no `browser_proxy` grant.
    unprivileged: String,
    /// The SQLite file the app runs on, kept for the test's lifetime.
    _db: Option<test_db::TestDb>,
}

async fn test_app() -> (axum::Router, Tokens) {
    let (database_url, temp_db) = test_db::shared();
    let (app, mut tokens) = test_app_at(database_url).await;
    tokens._db = temp_db;
    (app, tokens)
}

async fn test_app_at(database_url: String) -> (axum::Router, Tokens) {
    let embedded = Arc::new(
        EmbeddedProvider::new(EmbeddedConfig {
            database_url: SecretString::from(database_url),
            pepper: SecretString::from("proxy-test-pepper".to_string()),
            session_ttl: Duration::from_secs(3600),
            bare_identifier_directory: None,
            dev: false,
        })
        .await
        .expect("failed to stand up EmbeddedProvider against DATABASE_URL"),
    );

    let engine = embedded.engine();
    let suffix = rand_suffix();

    let proxy = pyratite_engine::types::ServiceToken::generate();
    engine
        .create_service(
            &format!("proxy-svc-{suffix}"),
            proxy.hash(),
            vec!["browser_proxy".to_string()],
            vec![RETURN_ORIGIN.to_string()],
        )
        .await
        .expect("create_service");

    let unprivileged = pyratite_engine::types::ServiceToken::generate();
    engine
        .create_service(
            &format!("plain-svc-{suffix}"),
            unprivileged.hash(),
            vec!["introspect".to_string()],
            vec![RETURN_ORIGIN.to_string()],
        )
        .await
        .expect("create_service");

    let config = Arc::new(ServerConfig {
        database_url: SecretString::from(String::new()),
        pepper: SecretString::from(String::new()),
        bind_addr: String::new(),
        cookie_domain: "proxy.test".to_string(),
        auth_ui_origin: AUTH_UI_ORIGIN.to_string(),
        session_ttl_hours: 1,
        bare_identifier_directory: None,
        factor_policy: pyratite::router::FactorPolicy::None,
        browser_public_origin: None,
        trusted_proxies: Default::default(),
        session_cors_origins: vec![],
        allow_served_inline: true,
        multi_account: false,
        oauth_as: None,
        dev: false,
    });

    let app = pyratite_server::api::router(embedded, config)
        .await
        .expect("router assembly");

    (
        app,
        Tokens {
            proxy: proxy.expose_secret().to_string(),
            unprivileged: unprivileged.expose_secret().to_string(),
            _db: None,
        },
    )
}

fn rand_suffix() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos())
        ^ std::process::id()
}

/// `GET /v1/login`, optionally claiming to act for another address.
fn login_request(client_ip: Option<&str>, service_token: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("GET")
        .uri(format!("/v1/login?return_to={RETURN_ORIGIN}/"))
        .header("accept", "application/json");

    if let Some(ip) = client_ip {
        builder = builder.header(CLIENT_IP_HEADER, ip);
    }
    if let Some(token) = service_token {
        builder = builder.header(SERVICE_TOKEN_HEADER, token);
    }

    builder.body(Body::empty()).unwrap()
}

/// The whole point of the header: without a token backing it, honouring it
/// would let any browser pick its own rate-limit bucket. Refuse rather
/// than silently ignore, so a misconfigured proxy fails loudly instead of
/// quietly rate-limiting all its users as one.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL against a disposable Postgres")]
async fn client_ip_claim_without_a_token_is_refused() {
    let (app, _tokens) = test_app().await;

    let resp = app
        .oneshot(login_request(Some("203.0.113.9"), None))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL against a disposable Postgres")]
async fn client_ip_claim_with_an_invalid_token_is_refused() {
    let (app, _tokens) = test_app().await;

    let resp = app
        .oneshot(login_request(
            Some("203.0.113.9"),
            Some("aeg_svc_not_a_real_token"),
        ))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

/// A valid token is not enough — `browser_proxy` is the grant that
/// authorizes speaking for someone else.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL against a disposable Postgres")]
async fn client_ip_claim_without_the_browser_proxy_grant_is_refused() {
    let (app, tokens) = test_app().await;

    let resp = app
        .oneshot(login_request(
            Some("203.0.113.9"),
            Some(&tokens.unprivileged),
        ))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL against a disposable Postgres")]
async fn browser_proxy_token_authorizes_the_claim() {
    let (app, tokens) = test_app().await;

    let resp = app
        .oneshot(login_request(Some("203.0.113.9"), Some(&tokens.proxy)))
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
}

/// A token that could not be looked up is not an invalid one: it is accepted
/// as soon as lookups work again.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL against a disposable Postgres")]
async fn a_failed_token_lookup_is_not_remembered() {
    let db = test_db::TestDb::new();
    let (app, tokens) = test_app_at(db.url()).await;
    let login = async || {
        let request = login_request(Some("203.0.113.9"), Some(&tokens.proxy));
        app.clone().oneshot(request).await.unwrap().status()
    };

    test_db::exec(&mut db.conn(), "ALTER TABLE pyratite.service RENAME TO service_away");
    assert_eq!(login().await, StatusCode::INTERNAL_SERVER_ERROR);
    test_db::exec(&mut db.conn(), "ALTER TABLE pyratite.service_away RENAME TO service");
    assert_eq!(login().await, StatusCode::OK);
}

/// Ordinary browser traffic carries neither header and must be untouched
/// by any of this.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL against a disposable Postgres")]
async fn unproxied_request_passes_through() {
    let (app, _tokens) = test_app().await;

    let resp = app.oneshot(login_request(None, None)).await.unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
}

/// The reason the whole mechanism exists. Behind a proxy every request
/// shares one peer address, so a rate limit keyed on it would let one
/// user's failed logins lock out everybody else on that service.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL against a disposable Postgres")]
async fn rate_limits_are_keyed_on_the_stated_client_not_the_proxy() {
    // Addresses no other run or test can have used: buckets are keyed on
    // the address literally and outlive the test on a shared database, so a
    // reused address could start this test already limited, or never limit
    // the bystander it should. IPv6 documentation space (2001:db8::/32)
    // leaves 96 random bits.
    let run = uuid::Uuid::new_v4().as_u128() as u64;
    let suffix = format!("{run:x}");
    let noisy = format!("2001:db8:1::{:x}:{:x}", run >> 48, run & 0xffff);
    let bystander = format!("2001:db8:2::{:x}:{:x}", run >> 48, run & 0xffff);

    let (app, tokens) = test_app().await;

    // One account allows 10 failures per address in a 15-minute window. The
    // windows are fixed, not sliding: a burst that straddles a window
    // boundary restarts its count once, which a slow (parallel, debug-build)
    // run hits now and then. So allow two windows' worth of attempts: 11 to
    // reach the limit, 11 more after one reset.
    let username = format!("ghost-{suffix}");
    let mut noisy_status = StatusCode::OK;
    for _ in 0..22 {
        noisy_status = failed_login(&app, &tokens.proxy, &noisy, &username).await;
        if noisy_status == StatusCode::TOO_MANY_REQUESTS {
            break;
        }
    }
    assert_eq!(
        noisy_status,
        StatusCode::TOO_MANY_REQUESTS,
        "the noisy client should have exhausted its own budget"
    );

    let bystander_status = failed_login(&app, &tokens.proxy, &bystander, &username).await;
    assert_eq!(
        bystander_status,
        StatusCode::UNAUTHORIZED,
        "a different end user behind the same proxy must still be able to log in"
    );
}

/// One full login attempt against a nonexistent user, on behalf of
/// `client_ip`. Returns the status of the password submission.
async fn failed_login(
    app: &axum::Router,
    proxy_token: &str,
    client_ip: &str,
    username: &str,
) -> StatusCode {
    let resp = app
        .clone()
        .oneshot(login_request(Some(client_ip), Some(proxy_token)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let flow: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let flow_id = flow["flow_id"].as_str().unwrap();
    let csrf = flow["csrf_token"].as_str().unwrap();

    let identified = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/flows/{flow_id}/identify"))
                .header("content-type", "application/json")
                .header(CLIENT_IP_HEADER, client_ip)
                .header(SERVICE_TOKEN_HEADER, proxy_token)
                .body(Body::from(
                    serde_json::json!({"identifier": username, "csrf_token": csrf}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap()
        .status();
    if identified != StatusCode::OK {
        return identified;
    }

    let body = serde_json::json!({
        "password": "definitely not the password",
        "csrf_token": csrf,
    });

    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/flows/{flow_id}/password"))
                .header("content-type", "application/json")
                .header(CLIENT_IP_HEADER, client_ip)
                .header(SERVICE_TOKEN_HEADER, proxy_token)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

/// A proxy built before the rename states the same claim as `X-Surge-*`. It is
/// held to the same rules.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL against a disposable Postgres")]
async fn surge_named_claims_are_checked_the_same_way() {
    let (app, tokens) = test_app().await;
    for (token, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some("aeg_svc_not_a_real_token"), StatusCode::FORBIDDEN),
        (Some(tokens.unprivileged.as_str()), StatusCode::FORBIDDEN),
        (Some(tokens.proxy.as_str()), StatusCode::OK),
    ] {
        let mut request = login_request(None, None);
        let headers = request.headers_mut();
        headers.insert("x-surge-client-ip", "203.0.113.9".parse().unwrap());
        if let Some(token) = token {
            headers.insert("x-surge-service-token", token.parse().unwrap());
        }
        let resp = app.clone().oneshot(request).await.unwrap();
        assert_eq!(resp.status(), expected, "{token:?}");
    }
}
