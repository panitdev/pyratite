//! Password sign-in through the service API and the `AuthProvider`s when the
//! account has TOTP, and what it takes to change second factors.
//!
//! cargo test -p pyratite-server --no-default-features --features sqlite --test direct_login
//! DATABASE_URL=postgres://... cargo test -p pyratite-server --test direct_login -- --ignored

mod oauth_support;

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use oauth_support::*;
use pyratite::{
    AuthError, AuthProvider, EmbeddedConfig, EmbeddedProvider, IdentityId, LinkSeed, Password,
    RemoteConfig, RemoteProvider,
};
use pyratite_engine::schema::login_flow;
use pyratite_engine::{IdentityState, ServiceToken};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";
const WRONG_CODE: &str = "000000";

fn unique() -> String {
    format!("u{}", &Uuid::new_v4().simple().to_string()[..20])
}

fn password(value: &str) -> Password {
    Password::new(value.to_owned().into()).unwrap()
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("origin", AUTH_UI_ORIGIN)
        .header("accept", "application/json")
        .header("x-pyratite-csrf", "1")
        .header("content-type", "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let body = if method == "GET" { Body::empty() } else { Body::from(body.to_string()) };
    let response = app.clone().oneshot(request.body(body).unwrap()).await.unwrap();
    (response.status(), body_json(response).await)
}

/// An account, and its authenticator once it has one. Codes come out in
/// increasing time steps, so each is valid and unused.
struct User {
    name: String,
    id: IdentityId,
    directory: Uuid,
    /// A session from before TOTP was turned on.
    cookie: String,
    secret: Option<String>,
    last_step: u64,
}

impl User {
    async fn new(h: &Harness) -> Self {
        let name = unique();
        let (status, body) = service(
            h,
            &h.service_token,
            "/v1/register-and-authenticate",
            json!({"identifier": name, "password": PASSWORD, "display_name": name}),
        )
        .await;
        assert_eq!(status, 201, "{body}");
        Self {
            id: IdentityId::from_uuid(
                body["session"]["identity"]["id"].as_str().unwrap().parse().unwrap(),
            ),
            directory: h.engine.list_directories().await.unwrap()[0].id,
            cookie: format!("pyratite_session={}", body["token"].as_str().unwrap()),
            name,
            secret: None,
            last_step: 0,
        }
    }

    async fn with_totp(h: &Harness) -> Self {
        let mut user = Self::new(h).await;
        user.turn_on_totp(h).await;
        user
    }

    async fn turn_on_totp(&mut self, h: &Harness) {
        self.turn_on_totp_with(h, PASSWORD).await;
    }

    async fn turn_on_totp_with(&mut self, h: &Harness, step_up: &str) {
        let (status, body) =
            self.account(h, "POST", "/totp/enroll", json!({"step_up": step_up})).await;
        assert_eq!(status, 200, "{body}");
        self.secret = Some(body["secret"].as_str().unwrap().to_owned());
        let code = self.code().await;
        let (status, body) = self.account(h, "POST", "/totp/confirm", json!({"code": code})).await;
        assert_eq!(status, 200, "{body}");
    }

    async fn account(
        &self,
        h: &Harness,
        method: &str,
        path: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        send(&h.app, method, &format!("/v1/factors{path}"), &[("cookie", &self.cookie)], body).await
    }

    async fn code(&mut self) -> String {
        loop {
            // The window is one step either side of now. Stay clear of its
            // edges, which move while the request runs.
            let step = (self.last_step + 1).max(now() / 30 - 1);
            let expires = (step + 2) * 30;
            if step <= now() / 30 + 1 && now() + 8 < expires {
                self.last_step = step;
                let secret = totp_rs::Secret::Encoded(self.secret.clone().unwrap());
                return totp_rs::TOTP::new_unchecked(
                    totp_rs::Algorithm::SHA1,
                    6,
                    1,
                    30,
                    secret.to_bytes().unwrap(),
                    None,
                    "test".into(),
                )
                .generate(step * 30);
            }
            if step <= now() / 30 + 1 {
                self.last_step = step;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn sign_in(&self, h: &Harness) -> (StatusCode, Value) {
        self.sign_in_as(h, &h.service_token).await
    }

    async fn sign_in_as(&self, h: &Harness, token: &str) -> (StatusCode, Value) {
        service(
            h,
            token,
            "/v1/authenticate/password",
            json!({"identifier": self.name, "password": PASSWORD}),
        )
        .await
    }

    /// The password step, up to its login token.
    async fn pending(&self, h: &Harness) -> String {
        let (status, body) = self.sign_in(h).await;
        assert_eq!((status, &body["error"]), (StatusCode::UNAUTHORIZED, &json!("totp_required")));
        body["login_token"].as_str().unwrap().to_owned()
    }

    /// A browser flow, past the password step.
    async fn browser_pending(&self, h: &Harness) -> (String, String) {
        let (status, flow) = send(&h.app, "GET", "/v1/login", &[], Value::Null).await;
        assert_eq!(status, 200);
        let id = flow["flow_id"].as_str().unwrap().to_owned();
        let csrf = flow["csrf_token"].as_str().unwrap().to_owned();
        for (step, mut body) in [
            ("identify", json!({"identifier": self.name})),
            ("password", json!({"password": PASSWORD})),
        ] {
            body["csrf_token"] = json!(csrf);
            let (status, body) =
                send(&h.app, "POST", &format!("/v1/flows/{id}/{step}"), &[], body).await;
            assert_eq!(status, 200, "{body}");
        }
        (id, csrf)
    }
}

/// A service API call for an end user at an address of its own.
async fn service(h: &Harness, token: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let ip = Uuid::new_v4();
    let ip = std::net::Ipv6Addr::from(ip.as_u128()).to_string();
    let bearer = format!("Bearer {token}");
    let headers = [("authorization", bearer.as_str()), ("x-pyratite-client-ip", ip.as_str())];
    send(&h.app, "POST", uri, &headers, body).await
}

async fn complete(h: &Harness, token: &str, login: &str, code: &str) -> (StatusCode, Value) {
    service(h, token, "/v1/authenticate/totp", json!({"login_token": login, "code": code})).await
}

async fn browser_totp(h: &Harness, flow: &(String, String), code: &str) -> (StatusCode, Value) {
    let body = json!({"code": code, "csrf_token": flow.1});
    send(&h.app, "POST", &format!("/v1/flows/{}/totp", flow.0), &[], body).await
}

async fn signed_in(h: &Harness, cookie: &str) -> bool {
    send(&h.app, "GET", "/v1/whoami", &[("cookie", cookie)], Value::Null).await.0 == 200
}

fn error(status: u16, code: &str) -> (u16, String) {
    (status, code.to_owned())
}

fn outcome((status, body): (StatusCode, Value)) -> (u16, String) {
    (status.as_u16(), body["error"].as_str().unwrap_or("ok").to_owned())
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn a_password_needs_a_code_once_totp_is_on() {
    let h = harness().await;
    let mut user = User::new(&h).await;
    let (status, body) = user.sign_in(&h).await;
    assert_eq!(status, 200, "no TOTP yet: {body}");
    user.turn_on_totp(&h).await;

    let (status, body) = user.sign_in(&h).await;
    assert_eq!(status, 401);
    let mut fields: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
    fields.sort();
    assert_eq!(fields, ["error", "expires_at", "login_token"]);
    assert_eq!(body["error"], "totp_required");
    let login = body["login_token"].as_str().unwrap();
    // The login token is no session.
    assert!(!signed_in(&h, &format!("pyratite_session={login}")).await);

    let wrong = complete(&h, &h.service_token, login, WRONG_CODE).await;
    assert_eq!(outcome(wrong), error(401, "invalid_credentials"));

    let code = user.code().await;
    let (status, body) = complete(&h, &h.service_token, login, &code).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["session"]["identity"]["id"], user.id.to_string());
    let cookie = format!("pyratite_session={}", body["token"].as_str().unwrap());
    assert!(signed_in(&h, &cookie).await);

    // Once only, even with another valid code.
    let code = user.code().await;
    let again = complete(&h, &h.service_token, login, &code).await;
    assert_eq!(outcome(again), error(401, "invalid_token"));
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn every_provider_completes_the_login_with_a_code() {
    let h = harness().await;
    let mut user = User::with_totp(&h).await;
    let embedded = EmbeddedProvider::new(EmbeddedConfig {
        database_url: h.database_url.clone().into(),
        pepper: TEST_PEPPER.to_owned().into(),
        session_ttl: Duration::from_secs(3600),
        bare_identifier_directory: Some(user.directory),
        dev: false,
    })
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = h.app.clone();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let remote = RemoteProvider::new(RemoteConfig {
        base_url: format!("http://{addr}").parse().unwrap(),
        service_token: h.service_token.clone().into(),
        cache_ttl: Duration::from_secs(1),
        cache_max_entries: 16,
        timeout: Duration::from_secs(30),
    })
    .unwrap();

    let mut tokens = Vec::new();
    for provider in [&embedded as &dyn AuthProvider, &remote] {
        let result = provider.authenticate_password(&user.name, &password(PASSWORD)).await;
        let Err(error @ AuthError::TotpRequired(_)) = result else {
            panic!("expected TotpRequired");
        };
        let shown = format!("{error} {error:?}");
        let AuthError::TotpRequired(login) = error else { unreachable!() };
        assert!(!shown.contains(login.token.expose_secret()), "{shown}");
        assert!(login.expires_at > chrono::Utc::now());

        let wrong = provider.authenticate_totp(&login.token, WRONG_CODE).await;
        assert!(matches!(wrong, Err(AuthError::InvalidCredentials)), "{wrong:?}");
        let code = user.code().await;
        let issued = provider.authenticate_totp(&login.token, &code).await.unwrap();
        assert_eq!(issued.session.identity.id, user.id);
        let used = provider.authenticate_totp(&login.token, &code).await;
        assert!(matches!(used, Err(AuthError::InvalidToken)), "{used:?}");

        let result = provider.authenticate_password(&user.name, &password(PASSWORD)).await;
        let Err(AuthError::TotpRequired(login)) = result else { panic!("expected TotpRequired") };
        tokens.push(login.token);
    }
    // Neither side completes the other's login.
    let crossed = embedded.authenticate_totp(&tokens[1], WRONG_CODE).await;
    assert!(matches!(crossed, Err(AuthError::InvalidToken)), "{crossed:?}");
    let crossed = remote.authenticate_totp(&tokens[0], WRONG_CODE).await;
    assert!(matches!(crossed, Err(AuthError::InvalidToken)), "{crossed:?}");

    // A linked external provider vouches for the user: no code.
    let subject = unique();
    embedded.link_identity(user.id, "idp", &subject, true).await.unwrap();
    let seed = LinkSeed { identifier: user.name.clone(), display_name: user.name.clone() };
    let linked = embedded.authenticate_by_link("idp", &subject, &seed).await.unwrap();
    assert_eq!(linked.issued.session.identity.id, user.id);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn a_login_token_works_only_for_the_service_that_got_it() {
    let h = harness().await;
    let mut user = User::with_totp(&h).await;
    let other = ServiceToken::generate();
    h.engine
        .create_service(&unique(), other.hash(), vec!["direct_auth".into()], vec![])
        .await
        .unwrap();
    let ungranted = ServiceToken::generate();
    h.engine
        .create_service(&unique(), ungranted.hash(), vec!["introspect".into()], vec![])
        .await
        .unwrap();

    let login = user.pending(&h).await;
    let code = user.code().await;
    let crossed = complete(&h, other.expose_secret(), &login, &code).await;
    assert_eq!(outcome(crossed), error(401, "invalid_token"));
    let refused = complete(&h, ungranted.expose_secret(), &login, &code).await;
    assert_eq!(outcome(refused), error(403, "forbidden"));

    // Nor does the browser flow API know it, or read out its CSRF token.
    let (status, body) =
        send(&h.app, "GET", &format!("/v1/flows/{login}"), &[], Value::Null).await;
    assert_eq!((status.as_u16(), body.get("csrf_token")), (404, None));
    let browser = browser_totp(&h, &(login.clone(), String::new()), &code).await;
    assert_eq!(outcome(browser), error(404, "not_found"));
    // And the service API completes no browser flow.
    let flow = user.browser_pending(&h).await;
    let crossed = complete(&h, &h.service_token, &flow.0, &code).await;
    assert_eq!(outcome(crossed), error(401, "invalid_token"));

    // None of that used up the code or the token.
    let done = complete(&h, &h.service_token, &login, &code).await;
    assert_eq!(outcome(done), error(200, "ok"));
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn a_code_works_once_across_browser_and_service_logins() {
    let h = harness().await;
    let mut user = User::with_totp(&h).await;

    let flow = user.browser_pending(&h).await;
    let login = user.pending(&h).await;
    let code = user.code().await;
    assert_eq!(outcome(browser_totp(&h, &flow, &code).await), error(200, "ok"));
    let replayed = complete(&h, &h.service_token, &login, &code).await;
    assert_eq!(outcome(replayed), error(401, "invalid_credentials"));

    let flow = user.browser_pending(&h).await;
    let code = user.code().await;
    let done = complete(&h, &h.service_token, &login, &code).await;
    assert_eq!(outcome(done), error(200, "ok"));
    let replayed = browser_totp(&h, &flow, &code).await;
    assert_eq!(outcome(replayed), error(401, "invalid_credentials"));

    // Confirming the enrollment again is no way to make a used code count.
    let again = user.account(&h, "POST", "/totp/confirm", json!({"code": code})).await;
    assert_eq!(outcome(again), error(404, "not_found"));
    let replayed = browser_totp(&h, &flow, &code).await;
    assert_eq!(outcome(replayed), error(401, "invalid_credentials"));
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn pending_login_starts_are_bounded_per_service_and_identity() {
    let h = harness().await;
    let mut user = User::with_totp(&h).await;
    let oldest = user.pending(&h).await;
    for _ in 1..9 {
        user.pending(&h).await;
    }

    // Both requests know the password, but just one slot remains.
    let (a, b) = tokio::join!(user.sign_in(&h), user.sign_in(&h));
    let (last, refused) = if a.0 == StatusCode::TOO_MANY_REQUESTS { (b, a) } else { (a, b) };
    assert_eq!(last.1["error"], "totp_required");
    assert!(matches!(refused.1["retry_after"].as_u64(), Some(1..=600)));
    assert_eq!(outcome(refused), error(429, "rate_limited"));

    // The limit must leave completion and other callers unaffected.
    let token = last.1["login_token"].as_str().unwrap();
    let done = complete(&h, &h.service_token, token, &user.code().await).await;
    assert_eq!(outcome(done), error(200, "ok"));
    assert_eq!(outcome(user.sign_in(&h).await), error(429, "rate_limited"));
    let other = ServiceToken::generate();
    h.engine
        .create_service(&unique(), other.hash(), vec!["direct_auth".into()], vec![])
        .await
        .unwrap();
    assert_eq!(user.sign_in_as(&h, other.expose_secret()).await.1["error"], "totp_required");
    User::with_totp(&h).await.pending(&h).await;

    // An expired row frees its slot before maintenance deletes it.
    diesel::update(login_flow::table.find(&oldest))
        .set(login_flow::expires_at.eq(chrono::Utc::now() - chrono::Duration::seconds(1)))
        .execute(&mut h.db().await)
        .await
        .unwrap();
    user.pending(&h).await;
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn a_pending_login_ends_with_time_and_wrong_codes() {
    let h = harness().await;
    let mut user = User::with_totp(&h).await;

    let login = user.pending(&h).await;
    diesel::update(login_flow::table.find(&login))
        .set(login_flow::expires_at.eq(chrono::Utc::now() - chrono::Duration::seconds(1)))
        .execute(&mut h.db().await)
        .await
        .unwrap();
    let code = user.code().await;
    let late = complete(&h, &h.service_token, &login, &code).await;
    assert_eq!(outcome(late), error(401, "session_expired"));

    let login = user.pending(&h).await;
    for _ in 0..5 {
        let wrong = complete(&h, &h.service_token, &login, WRONG_CODE).await;
        assert_eq!(outcome(wrong), error(401, "invalid_credentials"));
    }
    let spent = complete(&h, &h.service_token, &login, &code).await;
    assert_eq!(outcome(spent), error(401, "session_expired"));

    // A new login starts afresh, and the code is still unused.
    let login = user.pending(&h).await;
    let done = complete(&h, &h.service_token, &login, &code).await;
    assert_eq!(outcome(done), error(200, "ok"));
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn concurrent_totp_submissions_share_the_last_attempt() {
    let h = harness().await;
    let user = User::with_totp(&h).await;
    let login = user.pending(&h).await;
    let flow = user.browser_pending(&h).await;
    for id in [&login, &flow.0] {
        diesel::update(login_flow::table.find(id))
            .set(login_flow::attempts.eq(4))
            .execute(&mut h.db().await)
            .await
            .unwrap();
    }

    let direct = || complete(&h, &h.service_token, &login, WRONG_CODE);
    let browser = || browser_totp(&h, &flow, WRONG_CODE);
    for pair in [tokio::join!(direct(), direct()), tokio::join!(browser(), browser())] {
        let mut results = [outcome(pair.0), outcome(pair.1)];
        results.sort();
        assert_eq!(results, [error(401, "invalid_credentials"), error(401, "session_expired")]);
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn a_pending_login_ends_when_the_account_changes() {
    let h = harness().await;

    let mut user = User::with_totp(&h).await;
    let login = user.pending(&h).await;
    h.engine.set_password(user.id, &password("a completely new password")).await.unwrap();
    let code = user.code().await;
    let stale = complete(&h, &h.service_token, &login, &code).await;
    assert_eq!(outcome(stale), error(401, "invalid_credentials"));

    let mut user = User::with_totp(&h).await;
    let login = user.pending(&h).await;
    h.engine.set_identity_state(user.id, IdentityState::Disabled).await.unwrap();
    let code = user.code().await;
    let disabled = complete(&h, &h.service_token, &login, &code).await;
    assert_eq!(outcome(disabled), error(403, "identity_disabled"));

    // Removing TOTP ends logins that wait for a code, for good: enrolling
    // again does not bring them back.
    let mut user = User::with_totp(&h).await;
    let login = user.pending(&h).await;
    let flow = user.browser_pending(&h).await;
    h.engine.remove_totp(user.id).await.unwrap();
    user.turn_on_totp(&h).await;
    let code = user.code().await;
    let stale = complete(&h, &h.service_token, &login, &code).await;
    assert_eq!(outcome(stale), error(401, "invalid_token"));
    let stale = browser_totp(&h, &flow, &code).await;
    assert_eq!(outcome(stale), error(401, "invalid_token"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn concurrent_completions_issue_one_session() {
    let h = Arc::new(harness().await);
    let mut user = User::with_totp(&h).await;
    // One login completed twice at once, and one code used on two logins.
    let (first, second) = (user.pending(&h).await, user.pending(&h).await);
    let code = user.code().await;
    let mut tasks = tokio::task::JoinSet::new();
    for login in [&first, &first, &first, &second, &second, &second] {
        let (h, login, code) = (h.clone(), login.clone(), code.clone());
        tasks.spawn(async move { outcome(complete(&h, &h.service_token, &login, &code).await) });
    }
    let results = tasks.join_all().await;
    assert_eq!(results.iter().filter(|r| r.0 == 200).count(), 1, "{results:?}");
    assert!(results.iter().all(|r| r.0 == 200 || r.0 == 401), "{results:?}");
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn every_use_of_a_code_shares_one_budget() {
    let h = harness().await;
    let user = User::with_totp(&h).await;
    // Budgets reset at fixed times: do not straddle one.
    while now() % 900 > 840 {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let (_, body) = user
        .account(&h, "POST", "/passphrase", json!({"step_up": PASSWORD}))
        .await;
    let phrase = body["passphrase"].as_str().unwrap().to_owned();

    // Every guess fails and rolls back, and still counts.
    let login = user.pending(&h).await;
    let flow = user.browser_pending(&h).await;
    let confirm = json!({"passphrase": phrase, "code": WRONG_CODE});
    for _ in 0..4 {
        let wrong = complete(&h, &h.service_token, &login, WRONG_CODE).await;
        assert_eq!(outcome(wrong), error(401, "invalid_credentials"));
    }
    for _ in 0..2 {
        let wrong = browser_totp(&h, &flow, WRONG_CODE).await;
        assert_eq!(outcome(wrong), error(401, "invalid_credentials"));
        let wrong = user.account(&h, "DELETE", "/totp", json!({"code": WRONG_CODE})).await;
        assert_eq!(outcome(wrong), error(401, "invalid_credentials"));
        let wrong = user.account(&h, "POST", "/passphrase/confirm", confirm.clone()).await;
        assert_eq!(outcome(wrong), error(401, "invalid_credentials"));
    }

    let limited = error(429, "rate_limited");
    let (status, body) = complete(&h, &h.service_token, &login, WRONG_CODE).await;
    assert!(body["retry_after"].as_u64().is_some_and(|s| s <= 900), "{body}");
    assert_eq!(outcome((status, body)), limited);
    assert_eq!(outcome(browser_totp(&h, &flow, WRONG_CODE).await), limited);
    let removal = user.account(&h, "DELETE", "/totp", json!({"code": WRONG_CODE})).await;
    assert_eq!(outcome(removal), limited);
    let passphrase = user.account(&h, "POST", "/passphrase/confirm", confirm).await;
    assert_eq!(outcome(passphrase), limited);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn refused_totp_checks_leave_the_address_budget_untouched() {
    use axum::extract::ConnectInfo;
    use pyratite::router::{Client, EngineRateLimiter, RateLimitConfig, RateLimiter};
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};

    let mut h = harness().await;
    let user = User::with_totp(&h).await;
    let login = user.pending(&h).await;
    let flow = user.browser_pending(&h).await;
    while now() % 900 > 890 {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    for _ in 0..10 {
        h.engine.check_totp_budget(user.id).await.unwrap();
    }

    // Both routes see the same fresh address.
    let ip = IpAddr::V6(Ipv6Addr::from(Uuid::new_v4().as_u128()));
    h.app = h.app.layer(axum::Extension(ConnectInfo(SocketAddr::new(ip, 4000))));
    let bearer = format!("Bearer {}", h.service_token);
    let address = ip.to_string();
    let headers = [("authorization", bearer.as_str()), ("x-pyratite-client-ip", address.as_str())];
    let body = json!({"login_token": login, "code": WRONG_CODE});
    let direct = send(&h.app, "POST", "/v1/authenticate/totp", &headers, body).await;
    assert_eq!(outcome(direct), error(429, "rate_limited"));
    assert_eq!(outcome(browser_totp(&h, &flow, WRONG_CODE).await), error(429, "rate_limited"));

    // Probe the shared counters with a one-attempt limit.
    let mut config = RateLimitConfig::default();
    config.authenticate_address.max_attempts = 1;
    EngineRateLimiter::new(h.engine.clone(), config)
        .check("login", "authenticate", Client::Ip(ip), None)
        .await
        .unwrap();
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn removing_totp_takes_a_code_or_the_passphrase() {
    let h = harness().await;
    let mut user = User::with_totp(&h).await;
    let has_totp = async |user: &User| h.engine.has_totp(user.id).await.unwrap();

    let (status, body) = user.account(&h, "DELETE", "/totp", json!({"step_up": PASSWORD})).await;
    assert_eq!(status, 422);
    assert!(body["message"].as_str().unwrap().contains("TOTP code is required"), "{body}");
    let code = user.code().await;
    for body in [json!({}), json!({"code": code, "step_up": PASSWORD})] {
        let refused = user.account(&h, "DELETE", "/totp", body).await;
        assert_eq!(outcome(refused), error(422, "validation_error"));
    }
    let wrong = user.account(&h, "DELETE", "/totp", json!({"code": WRONG_CODE})).await;
    assert_eq!(outcome(wrong), error(401, "invalid_credentials"));
    assert!(has_totp(&user).await);

    let removed = user.account(&h, "DELETE", "/totp", json!({"code": code})).await;
    assert_eq!(outcome(removed), error(200, "ok"));
    assert!(!has_totp(&user).await);
    assert!(signed_in(&h, &user.cookie).await, "existing sessions stay valid");
    assert_eq!(user.sign_in(&h).await.0, 200, "the password is enough again");

    // An enrollment that was never confirmed guards nothing.
    let (status, _) = user.account(&h, "POST", "/totp/enroll", json!({"step_up": PASSWORD})).await;
    assert_eq!(status, 200);
    let cancelled = user.account(&h, "DELETE", "/totp", json!({"step_up": PASSWORD})).await;
    assert_eq!(outcome(cancelled), error(200, "ok"));

    // With a passphrase, it works in place of a code. The password does not.
    let mut user = User::with_totp(&h).await;
    let phrase = h.engine.begin_passphrase_enrollment(user.id).await.unwrap();
    let code = user.code().await;
    h.engine.confirm_passphrase(user.id, &phrase, Some(&code)).await.unwrap();
    let refused = user.account(&h, "DELETE", "/totp", json!({"step_up": PASSWORD})).await;
    assert_eq!(outcome(refused), error(401, "invalid_credentials"));
    let removed = user.account(&h, "DELETE", "/totp", json!({"step_up": phrase})).await;
    assert_eq!(outcome(removed), error(200, "ok"));
    assert!(!has_totp(&user).await);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL")]
async fn a_passphrase_beside_totp_takes_a_code() {
    let h = harness().await;
    let mut user = User::new(&h).await;
    let step_up = json!({"step_up": PASSWORD});

    // Begun before TOTP was turned on: confirming it still takes a code.
    let (_, body) = user.account(&h, "POST", "/passphrase", step_up.clone()).await;
    let early = body["passphrase"].as_str().unwrap().to_owned();
    user.turn_on_totp(&h).await;
    let refused =
        user.account(&h, "POST", "/passphrase/confirm", json!({"passphrase": early})).await;
    assert_eq!(outcome(refused), error(422, "validation_error"));

    // Another passphrase needs no code of its own and replaces the first.
    let (status, body) = user.account(&h, "POST", "/passphrase", step_up).await;
    assert_eq!(status, 200, "{body}");
    let phrase = body["passphrase"].as_str().unwrap().to_owned();
    let code = user.code().await;
    // A wrong passphrase leaves the code unused.
    for (passphrase, code) in [(&early, code.as_str()), (&phrase, WRONG_CODE)] {
        let body = json!({"passphrase": passphrase, "code": code});
        let wrong = user.account(&h, "POST", "/passphrase/confirm", body).await;
        assert_eq!(outcome(wrong), error(401, "invalid_credentials"));
        assert!(!h.engine.has_passphrase(user.id).await.unwrap());
    }
    let body = json!({"passphrase": phrase, "code": code});
    let confirmed = user.account(&h, "POST", "/passphrase/confirm", body).await;
    assert_eq!(outcome(confirmed), error(200, "ok"));

    // The code went with it.
    let login = user.pending(&h).await;
    let replayed = complete(&h, &h.service_token, &login, &code).await;
    assert_eq!(outcome(replayed), error(401, "invalid_credentials"));
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn changes_to_second_factors_are_recorded() {
    use pyratite_engine::schema::audit_log;
    let h = harness().await;
    let mut user = User::with_totp(&h).await;
    let ok = |(status, body): (StatusCode, Value)| {
        assert_eq!(status, 200, "{body}");
        body
    };
    let code = user.code().await;
    ok(user.account(&h, "DELETE", "/totp", json!({"code": code})).await);
    // Removing what is not there is not a change.
    ok(user.account(&h, "DELETE", "/passphrase", json!({"step_up": PASSWORD})).await);

    let body = json!({"step_up": PASSWORD});
    let phrase = ok(user.account(&h, "POST", "/passphrase", body).await)["passphrase"].clone();
    ok(user.account(&h, "POST", "/passphrase/confirm", json!({"passphrase": phrase})).await);
    user.turn_on_totp_with(&h, phrase.as_str().unwrap()).await;
    for path in ["/totp", "/passphrase"] {
        ok(user.account(&h, "DELETE", path, json!({"step_up": phrase})).await);
    }

    let entries: Vec<(String, Value, Value, Option<Value>)> = audit_log::table
        .order(audit_log::id.asc())
        .select((audit_log::action, audit_log::actor, audit_log::subject, audit_log::detail))
        .load(&mut h.db().await)
        .await
        .unwrap();
    let actions: Vec<_> = entries
        .iter()
        .filter(|(action, actor, ..)| {
            *actor == json!({"type": "identity", "id": user.id})
                && (action.starts_with("totp") || action.starts_with("passphrase"))
        })
        .map(|(action, _, subject, detail)| {
            assert_eq!((subject, detail), (&json!({"identity_id": user.id}), &None));
            action.as_str()
        })
        .collect();
    assert_eq!(
        actions,
        [
            "totp_enrolled",
            "totp_removed",
            "passphrase_enrolled",
            "totp_enrolled",
            "totp_removed",
            "passphrase_removed",
        ]
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn failed_audit_rolls_back_factor_changes() {
    let h = harness().await;
    let mut user = User::new(&h).await;
    let id = user.id;
    let engine = &h.engine;
    let phrase = engine.begin_passphrase_enrollment(id).await.unwrap();
    user.secret = Some(engine.begin_totp_enrollment(id).await.unwrap().secret_base32);

    let mut db = h.db().await;
    let reject = "CREATE TRIGGER reject_audit BEFORE INSERT ON audit_log
                  BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END";
    diesel::sql_query(reject).execute(&mut db).await.unwrap();
    let audit_failed = |result| assert!(matches!(result, Err(AuthError::Internal(_))), "{result:?}");
    audit_failed(engine.confirm_passphrase(id, &phrase, None).await);
    // Use the current step so the code stays valid through the passphrase retry.
    user.last_step = now() / 30 - 1;
    let code = user.code().await;
    audit_failed(engine.confirm_totp(id, &code).await);
    assert!(!engine.has_totp(id).await.unwrap());
    assert!(!engine.has_passphrase(id).await.unwrap());

    // Both enrollments are still pending and can be retried.
    diesel::sql_query("DROP TRIGGER reject_audit").execute(&mut db).await.unwrap();
    engine.confirm_passphrase(id, &phrase, None).await.unwrap();
    engine.confirm_totp(id, &code).await.unwrap();

    diesel::sql_query(reject).execute(&mut db).await.unwrap();
    audit_failed(engine.remove_totp_with_passphrase(id, &phrase).await);
    audit_failed(engine.remove_passphrase_with_step_up(id, &phrase).await);
    let code = user.code().await;
    audit_failed(engine.remove_totp_with_code(id, &code).await);
    assert!(engine.has_totp(id).await.unwrap());
    assert!(engine.has_passphrase(id).await.unwrap());

    // The failed removal did not consume the code either.
    diesel::sql_query("DROP TRIGGER reject_audit").execute(&mut db).await.unwrap();
    engine.remove_totp_with_code(id, &code).await.unwrap();
}
