//! `RemoteProvider`'s browser router in front of a real pyratite-server.
//!
//! The server also has a service API, for callers holding a service token. The
//! browser router carries such a token on every request it forwards, so these
//! tests pin that it forwards the browser routes and nothing else.

mod oauth_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use oauth_support::*;
use pyratite::router::BrowserRouterConfig;
use pyratite::{AuthProvider, RemoteConfig, RemoteProvider};
use tower::ServiceExt;

struct Setup {
    harness: Harness,
    /// The browser router under test.
    proxy: Router,
    /// Carries `browser_proxy` and grants on the service API.
    token: String,
    /// Requests that reached the server's host.
    received: Arc<AtomicUsize>,
}

/// pyratite-server listening under `/auth`, and a browser router pointed at it.
async fn setup() -> Setup {
    let harness = harness().await;
    let token = pyratite_engine::types::ServiceToken::generate();
    harness
        .engine
        .create_service(
            &format!("remote-svc-{}", uuid::Uuid::new_v4().simple()),
            token.hash(),
            ["browser_proxy", "identity_read", "direct_auth"]
                .map(String::from)
                .to_vec(),
            vec![],
        )
        .await
        .unwrap();
    let token = token.expose_secret().to_string();

    let received = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&received);
    let host = Router::new().nest("/auth", harness.app.clone()).layer(
        axum::middleware::from_fn(move |request: Request, next: Next| {
            counter.fetch_add(1, Ordering::SeqCst);
            next.run(request)
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}/auth", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, host).await.unwrap() });

    let provider = RemoteProvider::new(RemoteConfig {
        base_url: base_url.parse().unwrap(),
        service_token: token.clone().into(),
        cache_ttl: Duration::from_secs(1),
        cache_max_entries: 1,
        timeout: Duration::from_secs(10),
    })
    .unwrap();
    let proxy = Arc::new(provider).browser_router(BrowserRouterConfig {
        cookie_domain: String::new(),
        session_ttl: Duration::from_secs(60),
        auth_ui_origin: AUTH_UI_ORIGIN.into(),
        session_cors_origins: vec![],
        browser_public_origin: None,
        trusted_proxies: Default::default(),
        rate_limiter: None,
        return_origins: None,
        bare_identifier_directory: None,
        factor_policy: None,
        allow_inline: None,
        multi_account: false,
        oauth_as: None,
        maintenance_interval: None,
    });
    Setup { harness, proxy, token, received }
}

fn request(method: &str, uri: &str, headers: &[(&str, &str)]) -> Request {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("origin", AUTH_UI_ORIGIN)
        .header("x-pyratite-csrf", "1")
        .header("content-type", "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(Body::from("{}")).unwrap()
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn the_browser_router_forwards_browser_routes() {
    let s = setup().await;
    let session = s.harness.sign_in().await;
    let cookie = format!("pyratite_session={session}");
    let response = s
        .proxy
        .oneshot(request("GET", "/v1/whoami", &[("cookie", &cookie)]))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(s.received.load(Ordering::SeqCst), 1);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn the_browser_router_does_not_expose_the_service_api() {
    let s = setup().await;
    s.harness.sign_in().await;
    let id = s.harness.identity_id().await;
    let bearer = format!("Bearer {}", s.token);
    let identity = format!("/v1/identities/{id}");

    // The token does work on the service API, for whoever holds it.
    let direct = request("GET", &identity, &[("authorization", &bearer)]);
    let response = s.harness.app.clone().oneshot(direct).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    for (method, path) in [
        ("GET", identity.clone()),
        ("GET", format!("{identity}/links")),
        ("POST", format!("{identity}/revoke-sessions")),
        ("POST", "/v1/sessions/verify".into()),
        ("POST", "/v1/register".into()),
        ("POST", "/v1/authenticate/password".into()),
        ("GET", "/v1/oauth/clients".into()),
        ("GET", format!("/v1/flows/..\\identities\\{id}")),
        ("GET", format!("/v1/flows/..%5Cidentities%5C{id}")),
        ("GET", format!("/v1/flows/..%2fidentities%2f{id}")),
        ("GET", format!("/v1/flows/%252e%252e%252fidentities%252f{id}")),
        ("POST", "/v1/flows/..\\authenticate/password".into()),
        ("POST", "/v1/flows/..\\..\\v1\\authenticate/password".into()),
        ("DELETE", format!("/v1/accounts/..\\identities\\{id}\\links")),
    ] {
        let status = s
            .proxy
            .clone()
            .oneshot(request(method, &path, &[("authorization", &bearer)]))
            .await
            .unwrap()
            .status();
        assert!(
            matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND),
            "{method} {path}: {status}"
        );
        assert_eq!(s.received.load(Ordering::SeqCst), 0, "{method} {path}");
    }

    // Nor does the service API take the header the browser router sends.
    let headers = [("x-pyratite-service-token", s.token.as_str())];
    let forwarded = request("GET", &identity, &headers);
    let response = s.harness.app.clone().oneshot(forwarded).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(response).await["error"], "missing_service_token");
}
