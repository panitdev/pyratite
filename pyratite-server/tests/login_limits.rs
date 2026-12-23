//! Which failed logins count against whom.
//!
//! On PostgreSQL these run against `DATABASE_URL` and are `#[ignore]`d:
//!
//!   DATABASE_URL=postgres://localhost/pyratite_test \
//!     cargo test -p pyratite-server --test login_limits -- --ignored
//!   cargo test -p pyratite-server --no-default-features --features sqlite --test login_limits

mod oauth_support;

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use oauth_support::*;
use pyratite::router::{Client, EngineRateLimiter, RateLimitConfig, RateLimiter};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";
const WRONG: &str = "not the right password";

/// Budgets reset at fixed times: leave `secs` before the next reset.
async fn stay_in_window(secs: u64) {
    while SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() % 900 > 900 - secs {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// An address in a network no other test uses.
fn address() -> IpAddr {
    Ipv6Addr::from(0x2001_0db8 << 96 | (Uuid::new_v4().as_u128() >> 32)).into()
}

fn username() -> String {
    format!("u{}", &Uuid::new_v4().simple().to_string()[..20])
}

async fn send(h: &Harness, request: axum::http::request::Builder, body: Value) -> (u16, Value) {
    let request = request
        .header("content-type", "application/json")
        .header("origin", AUTH_UI_ORIGIN);
    let body = match body {
        Value::Null => Body::empty(),
        body => Body::from(body.to_string()),
    };
    let response = h.app.clone().oneshot(request.body(body).unwrap()).await.unwrap();
    (response.status().as_u16(), body_json(response).await)
}

/// A password login through the service API.
async fn direct(h: &Harness, ip: IpAddr, user: &str, password: &str) -> u16 {
    let request = Request::post("/v1/authenticate/password")
        .header("authorization", format!("Bearer {}", h.service_token))
        .header("x-pyratite-client-ip", ip.to_string());
    send(h, request, json!({"identifier": user, "password": password})).await.0
}

/// One step of a new browser login flow.
async fn browser(h: &Harness, ip: IpAddr, user: &str, step: &str, mut body: Value) -> u16 {
    let peer = ConnectInfo(SocketAddr::new(ip, 4000));
    let start = Request::get("/v1/login").header("accept", "application/json").extension(peer);
    let (status, flow) = send(h, start, Value::Null).await;
    assert_eq!(status, 200, "{flow}");
    let id = flow["flow_id"].as_str().unwrap();
    let post = |step: &str| Request::post(format!("/v1/flows/{id}/{step}")).extension(peer);
    let identify = json!({"identifier": user, "csrf_token": flow["csrf_token"]});
    assert_eq!(send(h, post("identify"), identify).await.0, 200);
    body["csrf_token"] = flow["csrf_token"].clone();
    send(h, post(step), body).await.0
}

/// A user and their passphrase.
async fn user(h: &Harness) -> (String, String) {
    let name = username();
    let directory = h.engine.list_directories().await.unwrap()[0].id;
    let id = h
        .engine
        .create_identity(directory, &pyratite_engine::Username::new(&name).unwrap(), &name)
        .await
        .unwrap()
        .id;
    let password = pyratite_engine::Password::new(PASSWORD.to_string().into()).unwrap();
    h.engine.set_password(id, &password).await.unwrap();
    let phrase = h.engine.begin_passphrase_enrollment(id).await.unwrap();
    h.engine.confirm_passphrase(id, &phrase, None).await.unwrap();
    (name, phrase)
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn failures_from_one_address_leave_the_user_free_elsewhere() {
    let h = harness().await;
    let (name, phrase) = user(&h).await;
    let (noisy, home) = (address(), address());
    stay_in_window(120).await;

    for _ in 0..10 {
        assert_eq!(direct(&h, noisy, &name, WRONG).await, 401);
    }
    // More attempts there are refused and use up nothing else.
    for _ in 0..45 {
        assert_eq!(direct(&h, noisy, &name, PASSWORD).await, 429);
    }
    let password = json!({"password": PASSWORD});
    assert_eq!(browser(&h, noisy, &name, "password", password.clone()).await, 429);
    assert_eq!(browser(&h, home, &name, "password", password.clone()).await, 200);
    assert_eq!(direct(&h, home, &name, PASSWORD).await, 200);

    // Passphrases have a budget of their own, even at the noisy address.
    let recover = json!({"passphrase": phrase, "new_password": PASSWORD});
    assert_eq!(browser(&h, noisy, &name, "recover", recover.clone()).await, 200);
    for _ in 0..10 {
        let wrong = json!({"passphrase": "not the phrase"});
        assert_eq!(browser(&h, noisy, &name, "passphrase", wrong).await, 401);
    }
    assert_eq!(browser(&h, noisy, &name, "recover", recover.clone()).await, 429);
    assert_eq!(browser(&h, home, &name, "recover", recover).await, 200);
    assert_eq!(browser(&h, home, &name, "password", password).await, 200);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn an_account_has_one_budget_across_addresses_and_routes() {
    let h = harness().await;
    let (known, phrase) = user(&h).await;
    let directory = h.engine.list_directories().await.unwrap()[0].id;
    stay_in_window(60).await;

    // The same for a name nobody holds.
    for name in [known.clone(), username()] {
        assert_eq!(direct(&h, address(), &name, WRONG).await, 401);
        let wrong = json!({"password": WRONG});
        assert_eq!(browser(&h, address(), &name, "password", wrong.clone()).await, 401);

        // The rest at once, without the hashing: 8 addresses, 10 each.
        let addresses: Vec<_> = (0..8).map(|_| address()).collect();
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..80 {
            let limiter = EngineRateLimiter::new(h.engine.clone(), RateLimitConfig::default());
            let (ip, account) = (addresses[i % 8], format!("{directory}:{name}"));
            tasks.spawn(async move {
                limiter.check("login", "authenticate", Client::Ip(ip), Some(&account)).await.is_ok()
            });
        }
        let accepted = tasks.join_all().await.into_iter().filter(|ok| *ok).count();
        assert_eq!(accepted, 48, "{name}");

        assert_eq!(direct(&h, address(), &name, WRONG).await, 429, "{name}");
        assert_eq!(browser(&h, address(), &name, "password", wrong).await, 429, "{name}");
    }
    let recover = json!({"passphrase": phrase, "new_password": PASSWORD});
    assert_eq!(browser(&h, address(), &known, "recover", recover).await, 200);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn a_correct_password_takes_back_only_its_own_attempt() {
    let h = harness().await;
    let (name, _) = user(&h).await;
    let ip = address();
    stay_in_window(120).await;

    for _ in 0..12 {
        assert_eq!(direct(&h, ip, &name, PASSWORD).await, 200);
    }
    for _ in 0..9 {
        assert_eq!(direct(&h, ip, &name, WRONG).await, 401);
    }
    assert_eq!(direct(&h, ip, &name, PASSWORD).await, 200);
    assert_eq!(browser(&h, ip, &name, "password", json!({"password": PASSWORD})).await, 200);
    assert_eq!(direct(&h, ip, &name, WRONG).await, 401);
    assert_eq!(direct(&h, ip, &name, PASSWORD).await, 429);
}
