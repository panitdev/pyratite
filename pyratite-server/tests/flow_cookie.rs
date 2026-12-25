//! The cookie of a login flow: a flow used with it needs it from then on, and
//! a flow whose cookie never arrives goes on without.
//!
//! cargo test -p pyratite-server --no-default-features --features sqlite --test flow_cookie
//! DATABASE_URL=postgres://... cargo test -p pyratite-server --test flow_cookie -- --ignored

mod oauth_support;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use oauth_support::*;
use pyratite::router::BrowserRouterConfig;
use pyratite::{AuthProvider, RemoteConfig, RemoteProvider};
use pyratite_engine::schema::login_flow;
use serde_json::{Value, json};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "another correct horse battery";
const STEPS: [&str; 6] = ["identify", "password", "totp", "passphrase", "recover", "register"];

/// A server on a database of its own, so that limits are not shared.
async fn server(multi_account: bool) -> Harness {
    let db = test_db::TestDb::new();
    let mut h = harness_at(db.url().into(), multi_account, |s| s).await;
    h.temp_db = Some(db);
    h
}

/// A cookie jar in front of `app`.
#[derive(Clone)]
struct Browser {
    app: Router,
    jar: BTreeMap<String, String>,
    /// Whether flow cookies are stored, and so sent.
    flow_cookies: bool,
}

struct Flow {
    id: String,
    csrf: Value,
}

impl Flow {
    fn cookie(&self) -> String {
        format!("pyratite_flow_{}", self.id)
    }
}

impl Browser {
    fn new(app: &Router, flow_cookies: bool) -> Self {
        Self { app: app.clone(), jar: BTreeMap::new(), flow_cookies }
    }

    async fn call(&mut self, method: &str, uri: &str, accept: &str, body: Value) -> Response {
        let cookies: Vec<_> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("origin", AUTH_UI_ORIGIN)
            .header("accept", accept)
            .header("content-type", "application/json")
            .header("x-pyratite-csrf", "1")
            .header("cookie", cookies.join("; "))
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        for header in response.headers().get_all("set-cookie") {
            let header = header.to_str().unwrap();
            let (name, value) = header.split(';').next().unwrap().split_once('=').unwrap();
            if !name.starts_with("pyratite_")
                || (name.starts_with("pyratite_flow_") && !self.flow_cookies)
            {
                continue;
            }
            if header.contains("Max-Age=0") {
                self.jar.remove(name);
            } else {
                self.jar.insert(name.into(), value.into());
            }
        }
        response
    }

    async fn json(&mut self, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
        let response = self.call(method, uri, "application/json", body).await;
        (response.status(), body_json(response).await)
    }

    async fn start_inline(&mut self) -> Flow {
        let (status, body) = self.json("GET", "/v1/login", Value::Null).await;
        assert_eq!(status, 200, "{body}");
        Flow {
            id: body["flow_id"].as_str().unwrap().into(),
            csrf: body["csrf_token"].clone(),
        }
    }

    async fn start_redirect(&mut self) -> Flow {
        let uri = format!("/v1/login?return_to={AUTH_UI_ORIGIN}/done");
        let response = self.call("GET", &uri, "text/html", Value::Null).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        self.open(&location(&response)).await
    }

    /// What the sign-in page does with its `?flow=`.
    async fn open(&mut self, page: &str) -> Flow {
        let id = query_param(page, "flow").unwrap();
        let (status, body) = self.get(&id).await;
        assert_eq!(status, 200, "{body}");
        Flow { id, csrf: body["csrf_token"].clone() }
    }

    async fn get(&mut self, id: &str) -> (StatusCode, Value) {
        self.json("GET", &format!("/v1/flows/{id}"), Value::Null).await
    }

    async fn post(&mut self, flow: &Flow, step: &str, mut body: Value) -> (StatusCode, Value) {
        body["csrf_token"] = flow.csrf.clone();
        self.json("POST", &format!("/v1/flows/{}/{step}", flow.id), body).await
    }

    async fn ok(&mut self, flow: &Flow, step: &str, body: Value) -> Value {
        let (status, body) = self.post(flow, step, body).await;
        assert!(status.is_success(), "{step}: {status} {body}");
        body
    }

    async fn identify(&mut self, flow: &Flow, name: &str) {
        self.ok(flow, "identify", json!({"identifier": name})).await;
    }

    async fn password(&mut self, flow: &Flow) -> Value {
        self.ok(flow, "password", json!({"password": PASSWORD})).await
    }

    async fn signed_in(&mut self) -> bool {
        self.json("GET", "/v1/whoami", Value::Null).await.0 == 200
    }
}

/// Every request for the flow but the browser's own is refused alike.
async fn assert_refused(browser: &mut Browser, flow: &Flow) {
    let refused = (StatusCode::UNAUTHORIZED, json!({"error": "invalid_token"}));
    assert_eq!(browser.get(&flow.id).await, refused);
    for step in STEPS {
        let body = json!({
            "identifier": "someone", "password": "not the password", "code": "000000",
            "passphrase": "not the passphrase", "new_password": NEW_PASSWORD,
        });
        assert_eq!(browser.post(flow, step, body).await, refused, "{step}");
    }
}

/// An account with a password, made without a browser.
async fn account(h: &Harness) -> (String, pyratite_engine::IdentityId) {
    let name = format!("u{}", &uuid::Uuid::new_v4().simple().to_string()[..20]);
    let username = pyratite_engine::Username::new(&name).unwrap();
    let password = pyratite_engine::Password::new(PASSWORD.to_owned().into()).unwrap();
    let directory = h.engine.list_directories().await.unwrap()[0].id;
    let identity = h.engine.create_identity(directory, &username, &name).await.unwrap();
    h.engine.set_password(identity.id, &password).await.unwrap();
    (name, identity.id)
}

fn code(secret: &str, offset: i64) -> String {
    let secret = totp_rs::Secret::Encoded(secret.into()).to_bytes().unwrap();
    totp_rs::TOTP::new_unchecked(
        totp_rs::Algorithm::SHA1, 6, 1, 30, secret, None, "test".into(),
    )
    .generate((chrono::Utc::now().timestamp() + offset * 30) as u64)
}

async fn turn_on_totp(h: &Harness, id: pyratite_engine::IdentityId) -> String {
    let secret = h.engine.begin_totp_enrollment(id).await.unwrap().secret_base32;
    h.engine.confirm_totp(id, &code(&secret, 0)).await.unwrap();
    secret
}

async fn turn_on_passphrase(h: &Harness, id: pyratite_engine::IdentityId) -> String {
    let passphrase = h.engine.begin_passphrase_enrollment(id).await.unwrap();
    h.engine.confirm_passphrase(id, &passphrase, None).await.unwrap();
    passphrase
}

/// One sign-in of each kind, inline and redirected. With `stranger`, a browser
/// without the cookie also tries every request once the flow has been used.
async fn every_sign_in(h: &Harness, app: &Router, flow_cookies: bool, stranger: bool) {
    for kind in ["password", "totp", "passphrase", "recover", "register"] {
        for redirect in [false, true] {
            let (mut name, id) = account(h).await;
            let mut browser = Browser::new(app, flow_cookies);
            let mut other = Browser::new(app, false);
            let flow = if redirect {
                browser.start_redirect().await
            } else {
                browser.start_inline().await
            };
            assert_eq!(browser.jar.contains_key(&flow.cookie()), flow_cookies);
            if kind == "register" {
                name = format!("n{}", &uuid::Uuid::new_v4().simple().to_string()[..20]);
            }
            browser.identify(&flow, &name).await;
            if stranger {
                assert_refused(&mut other, &flow).await;
            }
            match kind {
                "password" => {
                    browser.password(&flow).await;
                }
                "totp" => {
                    let secret = turn_on_totp(h, id).await;
                    assert_eq!(browser.password(&flow).await["status"], "totp_required");
                    if stranger {
                        assert_refused(&mut other, &flow).await;
                    }
                    let (status, body) = browser.get(&flow.id).await;
                    assert_eq!((status, &body["state"]), (StatusCode::OK, &json!("awaiting_totp")));
                    browser.ok(&flow, "totp", json!({"code": code(&secret, 1)})).await;
                }
                "passphrase" => {
                    let passphrase = turn_on_passphrase(h, id).await;
                    browser.ok(&flow, kind, json!({"passphrase": passphrase})).await;
                }
                "recover" => {
                    let passphrase = turn_on_passphrase(h, id).await;
                    let body = json!({"passphrase": passphrase, "new_password": NEW_PASSWORD});
                    browser.ok(&flow, kind, body).await;
                }
                _ => {
                    browser.ok(&flow, kind, json!({"password": PASSWORD})).await;
                }
            }
            assert!(browser.signed_in().await, "{kind}");
            if stranger {
                assert_refused(&mut other, &flow).await;
                assert!(!other.signed_in().await);
            }
        }
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
async fn a_flow_used_with_its_cookie_needs_it_at_every_step() {
    for multi_account in [false, true] {
        let h = server(multi_account).await;
        every_sign_in(&h, &h.app, true, true).await;
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
async fn a_flow_whose_cookie_never_arrives_completes() {
    for multi_account in [false, true] {
        let h = server(multi_account).await;
        every_sign_in(&h, &h.app, false, false).await;
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
async fn the_cookie_follows_the_session_cookie_conventions() {
    let h = server(false).await;
    let mut browser = Browser::new(&h.app, true);
    let response = browser.call("GET", "/v1/login", "application/json", Value::Null).await;
    let cookies: Vec<_> = response.headers().get_all("set-cookie").iter().collect();
    let [cookie] = cookies[..] else { panic!("{cookies:?}") };
    let cookie = cookie.to_str().unwrap().to_owned();
    let id = body_json(response).await["flow_id"].as_str().unwrap().to_owned();
    let (pair, attributes) = cookie.split_once("; ").unwrap();
    let token = pair.strip_prefix(&format!("pyratite_flow_{id}=")).unwrap();
    let mut attributes: Vec<_> = attributes.split("; ").collect();
    attributes.sort();
    assert_eq!(
        attributes,
        ["Domain=oauth.test", "HttpOnly", "Max-Age=600", "Path=/", "SameSite=Lax", "Secure"]
    );

    // Only a hash is stored.
    let stored: Option<Vec<u8>> = login_flow::table
        .find(&id)
        .select(login_flow::flow_token_hash)
        .first(&mut h.db().await)
        .await
        .unwrap();
    let token = pyratite_engine::FlowToken::from_raw(token).unwrap();
    assert_eq!(stored, Some(token.hash()));
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
async fn refused_requests_do_not_count_as_attempts() {
    let h = server(false).await;
    let (name, _) = account(&h).await;
    let mut browser = Browser::new(&h.app, true);
    let flow = browser.start_inline().await;
    browser.identify(&flow, &name).await;
    let mut other = Browser::new(&h.app, false);
    for _ in 0..6 {
        assert_refused(&mut other, &flow).await;
    }
    let (status, body) = browser.get(&flow.id).await;
    assert_eq!((status, &body["error"]), (StatusCode::OK, &Value::Null));
    browser.password(&flow).await;
    assert!(browser.signed_in().await);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
async fn flows_open_side_by_side_each_complete() {
    for multi_account in [false, true] {
        let h = server(multi_account).await;
        let (name, _) = account(&h).await;
        let mut browser = Browser::new(&h.app, true);
        let first = browser.start_redirect().await;
        let second = browser.start_inline().await;
        browser.identify(&second, &name).await;
        browser.identify(&first, &name).await;
        // Another tab completes one of them, with a jar of the same browser.
        let mut tab = browser.clone();
        tab.password(&second).await;
        assert!(tab.signed_in().await);
        browser.password(&first).await;
        assert!(browser.signed_in().await);
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
async fn a_cookie_of_another_flow_counts_as_none() {
    let h = server(false).await;
    let (name, _) = account(&h).await;
    let mut browser = Browser::new(&h.app, true);
    let earlier = browser.start_inline().await;
    let flow = browser.start_inline().await;
    let own = browser.jar.remove(&flow.cookie()).unwrap();
    let foreign = browser.jar[&earlier.cookie()].clone();

    // It neither ties the flow to this browser...
    for value in [foreign.as_str(), "", "malformed"] {
        browser.jar.insert(flow.cookie(), value.into());
        assert_eq!(browser.get(&flow.id).await.0, 200, "{value}");
    }
    browser.jar.remove(&flow.cookie());
    browser.identify(&flow, &name).await;

    // ...nor stands in for the flow's own once that is required. A second
    // cookie of the same name does no harm.
    browser.jar.insert(flow.cookie(), format!("{foreign}; {}={own}", flow.cookie()));
    assert_eq!(browser.get(&flow.id).await.0, 200);
    for value in [foreign.as_str(), "", "malformed"] {
        let mut other = Browser::new(&h.app, false);
        other.jar.insert(flow.cookie(), value.into());
        assert_refused(&mut other, &flow).await;
    }
    browser.password(&flow).await;
    assert!(browser.signed_in().await);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
async fn concurrent_first_requests_agree() {
    let h = server(false).await;
    let (name, _) = account(&h).await;
    for _ in 0..5 {
        let mut browser = Browser::new(&h.app, true);
        let flow = Arc::new(browser.start_inline().await);
        let requests: Vec<_> = (0..8)
            .map(|_| {
                let (mut tab, flow) = (browser.clone(), Arc::clone(&flow));
                tokio::spawn(async move { tab.get(&flow.id).await.0 })
            })
            .collect();
        for request in requests {
            assert_eq!(request.await.unwrap(), 200);
        }
        assert_refused(&mut Browser::new(&h.app, false), &flow).await;
        browser.identify(&flow, &name).await;
        browser.password(&flow).await;
        assert!(browser.signed_in().await);
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
async fn a_flow_from_before_the_cookie_completes() {
    let h = server(false).await;
    let (name, _) = account(&h).await;
    let mut browser = Browser::new(&h.app, true);
    let flow = browser.start_inline().await;
    diesel::update(login_flow::table.find(&flow.id))
        .set(login_flow::flow_token_hash.eq(None::<Vec<u8>>))
        .execute(&mut h.db().await)
        .await
        .unwrap();
    browser.identify(&flow, &name).await;
    let mut without = Browser::new(&h.app, false);
    without.password(&flow).await;
    assert!(without.signed_in().await);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
async fn repeated_sign_ins_bound_the_cookie_header() {
    let h = server(false).await;
    let mut browser = Browser::new(&h.app, true);
    browser.jar.insert("pyratite_flow_unrelated".into(), "keep".into());
    for _ in 0..120 {
        let flow = browser.start_inline().await;
        assert!(browser.jar.contains_key(&flow.cookie()));
        assert_eq!(browser.jar["pyratite_flow_unrelated"], "keep");
        assert!(browser.jar.len() <= 17);
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
async fn oauth_sign_ins_carry_a_flow_cookie() {
    let h = server(true).await;
    let client = h.client(true).await;
    let pkce = Pkce::generate();
    let uri = h.authorize_uri(&client, &pkce, Some(&h.resource_uri), Some("mcp:read"));
    let mut browser = Browser::new(&h.app, true);

    for _ in 0..16 {
        browser.start_inline().await;
    }

    // The first sign-in starts from the authorization request, the second from
    // the account picker.
    for picker in [false, true] {
        let (name, _) = account(&h).await;
        let page = if picker {
            let uri = format!("{uri}&prompt=select_account");
            let response = browser.call("GET", &uri, "text/html", Value::Null).await;
            let request = query_param(&location(&response), "request_id").unwrap();
            let path = format!("/v1/oauth/authorization-requests/{request}/account");
            let body = json!({"use_another_account": true});
            let (status, body) = browser.json("POST", &path, body).await;
            assert_eq!(status, 200, "{body}");
            body["redirect_to"].as_str().unwrap().to_owned()
        } else {
            location(&browser.call("GET", &uri, "text/html", Value::Null).await)
        };
        let flow = browser.open(&page).await;
        assert!(browser.jar.contains_key(&flow.cookie()));

        assert_eq!(browser.jar.keys().filter(|k| k.starts_with("pyratite_flow_")).count(), 16);

        // The rest of the browser's cookies are not enough.
        let mut other = browser.clone();
        other.jar.remove(&flow.cookie());
        assert_refused(&mut other, &flow).await;

        browser.identify(&flow, &name).await;
        let resume = browser.password(&flow).await["return_to"].as_str().unwrap().to_owned();
        let response = browser.call("GET", &resume, "text/html", Value::Null).await;
        assert!(query_param(&location(&response), "code").is_some());
    }
}

/// This crate's proxy, in front of `upstream` served over HTTP.
async fn proxy(h: &Harness, upstream: Router) -> Router {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
    let token = pyratite_engine::types::ServiceToken::generate();
    let name = format!("proxy-{}", uuid::Uuid::new_v4().simple());
    h.engine
        .create_service(&name, token.hash(), vec!["browser_proxy".into()], vec![])
        .await
        .unwrap();
    let remote = RemoteProvider::new(RemoteConfig {
        base_url: base_url.parse().unwrap(),
        service_token: token.expose_secret().to_owned().into(),
        cache_ttl: Duration::from_secs(1),
        cache_max_entries: 1,
        // Argon2 in an unoptimized build is slow.
        timeout: Duration::from_secs(60),
    })
    .unwrap();
    Arc::new(remote).browser_router(BrowserRouterConfig {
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
    })
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
async fn a_proxy_passes_the_cookie_both_ways() {
    let h = server(false).await;
    let proxy = proxy(&h, h.app.clone()).await;
    every_sign_in(&h, &proxy, true, true).await;
}

/// Version 0.1.0 returns every cookie but forwards only the session ones.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
async fn a_proxy_that_drops_the_cookie_completes_sign_ins() {
    let h = server(false).await;
    let upstream = h.app.clone().layer(axum::middleware::map_request(
        |mut request: axum::extract::Request| async move {
            request.headers_mut().remove("x-pyratite-flow-cookies");
            let kept: Vec<_> = request
                .headers()
                .get_all("cookie")
                .iter()
                .flat_map(|header| header.to_str().unwrap().split("; "))
                .filter(|pair| !pair.starts_with("pyratite_flow_"))
                .map(String::from)
                .collect();
            request.headers_mut().remove("cookie");
            if !kept.is_empty() {
                request.headers_mut().insert("cookie", kept.join("; ").parse().unwrap());
            }
            request
        },
    ));
    let proxy = proxy(&h, upstream).await;
    let mut browser = Browser::new(&proxy, true);
    for _ in 0..32 {
        browser.start_inline().await;
        assert!(browser.jar.is_empty());
    }
    every_sign_in(&h, &proxy, false, false).await;
}
