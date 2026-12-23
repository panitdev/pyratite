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
