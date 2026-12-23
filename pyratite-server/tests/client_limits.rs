//! Whose address a request is counted against.
//!
//! On PostgreSQL these need `DATABASE_URL` and are `#[ignore]`d:
//!
//!   cargo test -p pyratite-server --test client_limits -- --ignored
//!   cargo test -p pyratite-server --no-default-features --features sqlite --test client_limits

mod oauth_support;

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use oauth_support::*;
use pyratite_engine::types::ServiceToken;
use serde_json::json;
use tower::ServiceExt;

/// A database of its own: the counters outlive a test on a shared one.
async fn harness(db: &test_db::TestDb) -> Harness {
    harness_at(db.url(), false, |mut settings| {
        settings.allow_dynamic_registration = true;
        settings
    })
    .await
}

/// Registers an OAuth client, which each address may do 10 times an hour.
async fn register(h: &Harness, peer: Option<&str>, headers: &[(&str, &str)]) -> u16 {
    let mut request = Request::post("/oauth2/register").header("content-type", "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    if let Some(peer) = peer {
        request = request.extension(ConnectInfo(SocketAddr::new(peer.parse().unwrap(), 4000)));
    }
    let body = json!({"redirect_uris": ["https://client.example/cb"]});
    let request = request.body(Body::from(body.to_string())).unwrap();
    h.app.clone().oneshot(request).await.unwrap().status().as_u16()
}

/// Waits until the hour, and with it the window, has a few minutes left.
async fn stay_in_window() {
    while std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() % 3600 > 3480 {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn a_trusted_proxy_names_the_client() {
    let db = test_db::TestDb::new();
    let h = harness(&db).await;
    stay_in_window().await;

    // Behind the trusted proxy, each client has its own limit, and what a
    // client puts in the header itself does not count.
    for i in 0..12 {
        let sent = format!("203.0.113.{i}");
        assert_eq!(register(&h, Some(TRUSTED_PROXY), &[("x-forwarded-for", &sent)]).await, 201);
    }
    for i in 0..11 {
        let sent = format!("192.0.2.{i}, 203.0.113.99");
        let status = register(&h, Some(TRUSTED_PROXY), &[("x-forwarded-for", &sent)]).await;
        assert_eq!(status, if i < 10 { 201 } else { 503 });
    }

    // Any other peer is the client, whatever it sends.
    for i in 0..11 {
        let sent = format!("192.0.2.{i}");
        let status = register(&h, Some("10.98.0.1"), &[("x-forwarded-for", &sent)]).await;
        assert_eq!(status, if i < 10 { 201 } else { 503 });
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn a_service_names_the_client_on_the_oauth_routes_too() {
    let db = test_db::TestDb::new();
    let h = harness(&db).await;
    stay_in_window().await;
    let token = ServiceToken::generate();
    let grants = vec!["browser_proxy".to_string()];
    h.engine.create_service("proxy", token.hash(), grants, vec![]).await.unwrap();
    let token = ("x-pyratite-service-token", token.expose_secret());

    let peer = Some("10.98.0.1");
    for i in 0..11 {
        let ip = format!("203.0.113.{i}");
        assert_eq!(register(&h, peer, &[token, ("x-pyratite-client-ip", &ip)]).await, 201);
    }
    let one = ("x-pyratite-client-ip", "203.0.113.99");
    for i in 0..11 {
        assert_eq!(register(&h, peer, &[token, one]).await, if i < 10 { 201 } else { 503 });
    }
    assert_eq!(register(&h, peer, &[token, one, one]).await, 400);
    assert_eq!(register(&h, peer, &[one]).await, 401);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn an_unknown_address_and_an_ipv6_network_are_limited() {
    let db = test_db::TestDb::new();
    let h = harness(&db).await;
    stay_in_window().await;

    for i in 0..11 {
        let peer = format!("2001:db8:1:2:{i}::1");
        assert_eq!(register(&h, Some(&peer), &[]).await, if i < 10 { 201 } else { 503 });
    }
    assert_eq!(register(&h, Some("2001:db8:1:3::1"), &[]).await, 201);

    // Without an address: 20 times the limit, for all of them together.
    for i in 0..201 {
        assert_eq!(register(&h, None, &[]).await, if i < 200 { 201 } else { 503 }, "{i}");
    }
    assert_eq!(register(&h, Some("192.0.2.1"), &[]).await, 201);
}

/// An address may start 300 flows in 10 minutes, of any kind.
async fn limits_started_flows(multi_account: bool) {
    let db = test_db::TestDb::new();
    let h = harness_at(db.url(), multi_account, |settings| settings).await;
    let client = h.client(false).await;
    let authorize = h.authorize_uri(&client, &Pkce::generate(), Some(&h.resource_uri), None);
    // With several accounts, an authorization stores a request and a login
    // flow for a browser nobody is signed in to. Otherwise the first thing
    // stored is the consent of someone who is.
    let (session, stored_flow) = if multi_account {
        (None, "/login?flow=")
    } else {
        (Some(h.sign_in().await), "/consent?consent_flow=")
    };
    while std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() % 600 > 480 {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }

    let get = async |peer: &str, uri: &str| {
        let mut request = Request::get(uri)
            .header("accept", "application/json")
            .extension(ConnectInfo(SocketAddr::new(peer.parse().unwrap(), 4000)));
        if let Some(session) = &session {
            request = request.header("cookie", format!("pyratite_session={session}"));
        }
        h.app.clone().oneshot(request.body(Body::empty()).unwrap()).await.unwrap()
    };
    let stored = || {
        ["login_flow", "oauth_consent_flow", "oauth_authorization_request", "browser_session"].map(
            |table| {
                let query = format!("SELECT count(*) FROM pyratite.{table}");
                test_db::count(&mut db.conn(), &query)
            },
        )
    };

    let (busy, other) = ("203.0.113.1", "203.0.113.2");
    for _ in 0..299 {
        assert_eq!(get(busy, "/v1/login").await.status(), 200);
    }
    // An invalid request stores nothing and does not count.
    assert_eq!(get(busy, "/v1/login?return_to=https://unknown.test").await.status(), 422);
    let target = location(&get(busy, &authorize).await);
    assert!(target.contains(stored_flow), "{target}");

    let before = stored();
    let limited = get(busy, "/v1/login").await;
    assert_eq!(limited.status(), 429);
    assert_eq!(body_json(limited).await["error"], "rate_limited");
    let refused = location(&get(busy, &authorize).await);
    assert!(refused.starts_with(CLIENT_REDIRECT), "{refused}");
    assert_eq!(query_param(&refused, "error").as_deref(), Some("temporarily_unavailable"));
    assert_eq!(stored(), before);

    assert_eq!(get(other, "/v1/login").await.status(), 200);
    let target = location(&get(other, &authorize).await);
    assert!(target.contains(stored_flow), "{target}");
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn started_logins_and_consents_are_limited() {
    limits_started_flows(false).await;
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires PostgreSQL with CREATE DATABASE")]
async fn started_logins_and_authorizations_are_limited() {
    limits_started_flows(true).await;
}
