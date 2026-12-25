//! Every completed multi-account login gives the browser a new token, and the
//! browser session ends with its last account.
mod oauth_support;

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    response::Response,
};
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use oauth_support::*;
use pyratite::{AuthProvider, RemoteConfig, RemoteProvider, router::BrowserRouterConfig};
use pyratite_engine::{
    AuthError, BrowserSessionToken, Password, Username, VerifiedLogin, db::ToDb,
};
use serde_json::{Value, json};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "a different battery staple";
const SIGN_IN: &str = "/v1/login";
const ADD_ACCOUNT: &str = "/v1/login?intent=add_account";

/// A browser that stores browser and legacy session cookies.
#[derive(Clone)]
struct Browser {
    app: Router,
    cookie: Option<String>,
    // A host-only cookie from before the deployment configured a domain.
    legacy: Option<String>,
}

impl Browser {
    fn new(app: &Router) -> Self {
        Self { app: app.clone(), cookie: None, legacy: None }
    }

    /// The same application, seen by a client that holds only `cookie`.
    fn holding(&self, cookie: &str) -> Self {
        Self { app: self.app.clone(), cookie: Some(cookie.to_owned()), legacy: None }
    }

    fn cookie(&self) -> String {
        self.cookie.clone().expect("the browser holds a cookie")
    }

    fn token(&self) -> BrowserSessionToken {
        BrowserSessionToken::from_raw(self.cookie().split_once('=').unwrap().1).unwrap()
    }

    async fn call(&mut self, method: &str, path: &str, account: Option<&str>, body: Option<Value>) -> Response {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", AUTH_UI_ORIGIN)
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .header("x-pyratite-csrf", "1");
        let cookies: Vec<_> = self.cookie.iter().chain(&self.legacy).map(String::as_str).collect();
        if !cookies.is_empty() {
            request = request.header("cookie", cookies.join("; "));
        }
        if let Some(account) = account {
            request = request.header("x-pyratite-account", account);
        }
        let body = body.map_or(Body::empty(), |body| Body::from(body.to_string()));
        let response = self.app.clone().oneshot(request.body(body).unwrap()).await.unwrap();
        for header in response.headers().get_all("set-cookie") {
            let header = header.to_str().unwrap();
            let value = || (!header.contains("Max-Age=0"))
                .then(|| header.split(';').next().unwrap().to_owned());
            if header.starts_with("pyratite_browser=") {
                self.cookie = value();
            } else if header.starts_with("pyratite_session=") && !header.contains("Domain=") {
                self.legacy = value();
            }
        }
        response
    }

    /// Starts a flow and binds it to `name`; returns its path and CSRF token.
    async fn identify(&mut self, login: &str, name: &str) -> (String, Value) {
        let response = self.call("GET", login, None, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let flow = body_json(response).await;
        let path = format!("/v1/flows/{}", flow["flow_id"].as_str().unwrap());
        let body = json!({"identifier": name, "csrf_token": flow["csrf_token"]});
        let response = self.call("POST", &format!("{path}/identify"), None, Some(body)).await;
        assert_eq!(response.status(), StatusCode::OK);
        (path, flow["csrf_token"].clone())
    }

    /// Runs a whole login whose last step is `step`; returns its response body.
    async fn login(&mut self, login: &str, name: &str, step: &str, mut body: Value) -> Value {
        let (path, csrf) = self.identify(login, name).await;
        body["csrf_token"] = csrf;
        let response = self.call("POST", &format!("{path}/{step}"), None, Some(body)).await;
        assert!(response.status().is_success(), "{step}: {}", response.status());
        body_json(response).await
    }

    async fn register(&mut self, login: &str, name: &str) -> String {
        let body = self.login(login, name, "register", json!({"password": PASSWORD})).await;
        body["account_id"].as_str().unwrap().to_owned()
    }

    /// The usernames in this browser, sorted, and its default account.
    async fn accounts(&mut self) -> (Vec<String>, Option<String>) {
        let response = self.call("GET", "/v1/accounts", None, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let list = body_json(response).await;
        let mut names: Vec<_> = list["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["identity"]["username"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        (names, list["default_account_id"].as_str().map(str::to_owned))
    }

    async fn whoami(&mut self, account: Option<&str>) -> StatusCode {
        self.call("GET", "/v1/whoami", account, None).await.status()
    }
}

fn name() -> String {
    uuid::Uuid::now_v7().simple().to_string()
}

fn sorted<const N: usize>(names: [&str; N]) -> Vec<String> {
    let mut names = names.map(str::to_owned).to_vec();
    names.sort();
    names
}

fn totp(secret: &str, step: u64) -> String {
    let secret = totp_rs::Secret::Encoded(secret.to_owned()).to_bytes().unwrap();
    let totp = totp_rs::TOTP::new_unchecked(
        totp_rs::Algorithm::SHA1, 6, 1, 30, secret, None, "test".into(),
    );
    totp.generate(chrono::Utc::now().timestamp() as u64 + step * 30)
}

/// `cookie` reaches none of `accounts`. A login can start with it, but only
/// outside the browser session it was for.
async fn assert_retired(browser: &Browser, cookie: &str, accounts: &[&str]) {
    let mut old = browser.holding(cookie);
    assert_eq!(old.accounts().await, (vec![], None));
    assert_eq!(old.whoami(None).await, StatusCode::UNAUTHORIZED);
    for account in accounts {
        assert_eq!(old.whoami(Some(account)).await, StatusCode::UNAUTHORIZED);
    }
    for (login, status) in [(SIGN_IN, StatusCode::OK), (ADD_ACCOUNT, StatusCode::UNAUTHORIZED)] {
        let response = old.call("GET", login, None, None).await;
        assert_eq!(response.status(), status);
    }
    assert_eq!(old.cookie.as_deref(), Some(cookie), "nothing replaced the old cookie");
}

/// Every step that completes a login, in one browser holding two accounts.
async fn each_login_replaces_the_token(h: &Harness, app: &Router) {
    let mut browser = Browser::new(app);
    let (work, personal) = (name(), name());
    let work_id = browser.register(SIGN_IN, &work).await;
    let first = browser.cookie();

    let personal_id = browser.register(ADD_ACCOUNT, &personal).await;
    let both = [work_id.as_str(), personal_id.as_str()];
    assert_ne!(browser.cookie(), first);
    assert_retired(&browser, &first, &both).await;

    // Enroll both factors for the second account.
    let pin = Some(personal_id.as_str());
    let step_up = json!({"step_up": PASSWORD});
    let response = browser.call("POST", "/v1/factors/passphrase", pin, Some(step_up)).await;
    let phrase = body_json(response).await["passphrase"].clone();
    let body = json!({"passphrase": phrase});
    let response = browser.call("POST", "/v1/factors/passphrase/confirm", pin, Some(body)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = browser
        .call("POST", "/v1/factors/totp/enroll", pin, Some(json!({"step_up": phrase})))
        .await;
    let secret = body_json(response).await["secret"].as_str().unwrap().to_owned();
    let body = json!({"code": totp(&secret, 0)});
    let response = browser.call("POST", "/v1/factors/totp/confirm", pin, Some(body)).await;
    assert_eq!(response.status(), StatusCode::OK);

    // Signing in again keeps the account, the default and the other member.
    let expect = (sorted([&work, &personal]), Some(work_id.clone()));
    let steps = [
        (&work, &work_id, "password", json!({"password": PASSWORD})),
        (&personal, &personal_id, "passphrase", json!({"passphrase": phrase})),
        (&personal, &personal_id, "recover", json!({"passphrase": phrase, "new_password": NEW_PASSWORD})),
    ];
    for (intent, (who, account, step, body)) in [SIGN_IN, ADD_ACCOUNT, SIGN_IN].into_iter().zip(steps) {
        let old = browser.cookie();
        let completed = browser.login(intent, who, step, body).await;
        assert_eq!(completed["account_id"], account.as_str(), "{step}");
        assert_ne!(browser.cookie(), old, "{step}");
        assert_retired(&browser, &old, &both).await;
        assert_eq!(browser.accounts().await, expect, "{step}");
    }

    // The password alone does not complete this login, and nor does a wrong code.
    let old = browser.cookie();
    let (path, csrf) = browser.identify(ADD_ACCOUNT, &personal).await;
    let body = json!({"password": NEW_PASSWORD, "csrf_token": csrf});
    let response = browser.call("POST", &format!("{path}/password"), None, Some(body)).await;
    assert_eq!(body_json(response).await["status"], "totp_required");
    let right = totp(&secret, 1);
    let wrong = if right == "000000" { "000001" } else { "000000" };
    let body = json!({"code": wrong, "csrf_token": csrf});
    let response = browser.call("POST", &format!("{path}/totp"), None, Some(body)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(browser.cookie(), old);
    assert_eq!(browser.accounts().await, expect);
    let body = json!({"code": right, "csrf_token": csrf});
    let response = browser.call("POST", &format!("{path}/totp"), None, Some(body)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_ne!(browser.cookie(), old);
    assert_retired(&browser, &old, &both).await;
    assert_eq!(browser.accounts().await, expect);

    // Changing the default is not a login.
    let old = browser.cookie();
    let body = json!({"account_id": personal_id});
    let response = browser.call("PUT", "/v1/accounts/default", None, Some(body)).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(browser.cookie(), old);

    // Rotation keeps the browser session, and with it the original expiry.
    use pyratite_engine::schema::browser_session as stored;
    let (issued, expires, revoked) = stored::table
        .filter(stored::token_hash.eq(browser.token().hash()))
        .select((stored::issued_at, stored::expires_at, stored::revoked_at))
        .first::<(chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>, Option<chrono::DateTime<chrono::Utc>>)>(&mut h.db().await)
        .await
        .unwrap();
    assert_eq!(expires - issued, chrono::Duration::hours(720));
    assert_eq!(revoked, None);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn each_completed_login_replaces_the_browser_token() {
    let h = harness_mode(true, |s| s).await;
    each_login_replaces_the_token(&h, &h.app).await;
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn each_completed_login_replaces_the_browser_token_through_the_proxy() {
    let h = harness_mode(true, |s| s).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let upstream = h.app.clone();
    let server = tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
    let service = pyratite_engine::types::ServiceToken::generate();
    h.engine
        .create_service(&format!("rotation-proxy-{}", h.suffix), service.hash(), vec!["browser_proxy".into()], vec![])
        .await
        .unwrap();
    let remote = RemoteProvider::new(RemoteConfig {
        base_url: base_url.parse().unwrap(),
        service_token: service.expose_secret().to_owned().into(),
        cache_ttl: std::time::Duration::from_secs(30),
        cache_max_entries: 10,
        timeout: std::time::Duration::from_secs(60),
    })
    .unwrap();
    let app = Arc::new(remote).browser_router(BrowserRouterConfig {
        cookie_domain: "oauth.test".into(),
        session_ttl: std::time::Duration::from_secs(3600),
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
    each_login_replaces_the_token(&h, &app).await;
    signing_out_ends_the_browser_session(&app).await;
    server.abort();
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn signing_out_is_recorded_under_each_account() {
    use pyratite_engine::schema::audit_log;
    let h = harness_mode(true, |s| s).await;
    let mut browser = Browser::new(&h.app);
    let mut sessions = Vec::new();
    for login in [SIGN_IN, ADD_ACCOUNT, ADD_ACCOUNT] {
        let body = browser.login(login, &name(), "register", json!({"password": PASSWORD})).await;
        let id = |field: &str| body["session"][field].clone();
        sessions.push((id("id"), id("identity")["id"].clone(), body["account_id"].clone()));
    }
    let account = sessions[0].2.as_str().unwrap();
    let response = browser.call("POST", "/v1/logout", Some(account), None).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let response = browser.call("POST", "/v1/logout-all", None, None).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // And with the cookie of a single-account browser, where signing out
    // again changes nothing.
    let single = harness().await;
    let cookie = format!("pyratite_session={}", single.sign_in().await);
    let identity = json!(single.identity_id().await);
    let mut browser = Browser::new(&single.app).holding(&cookie);
    for _ in 0..2 {
        let response = browser.call("POST", "/v1/logout", None, None).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    let entries = async |h: &Harness| {
        audit_log::table
            .filter(audit_log::action.eq("revoke_session"))
            .select((audit_log::actor, audit_log::subject))
            .load::<(Value, Value)>(&mut h.db().await)
            .await
            .unwrap()
    };
    let of = |entries: &[(Value, Value)], identity: &Value| -> Vec<Value> {
        let ours = entries.iter().filter(|(_, subject)| subject["identity_id"] == *identity);
        ours.map(|(actor, subject)| {
            assert_eq!(*actor, json!({"type": "identity", "id": identity}));
            subject["session_id"].clone()
        })
        .collect()
    };
    let multi = entries(&h).await;
    for (session, identity, _) in &sessions {
        assert_eq!(of(&multi, identity), [session.clone()]);
    }
    assert_eq!(of(&entries(&single).await, &identity).len(), 1);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn plain_sign_in_and_last_account_removal_clear_legacy_cookies() {
    let old = harness().await;
    let legacy = format!("pyratite_session={}", old.sign_in().await);
    let h = harness_at(old.database_url.clone(), true, |s| s).await;
    let personal = name();
    Browser::new(&h.app).register(SIGN_IN, &personal).await;

    for logout in [true, false] {
        let mut browser = Browser::new(&h.app);
        browser.legacy = Some(legacy.clone());
        assert_eq!(browser.whoami(None).await, StatusCode::OK);
        let login = browser.login(SIGN_IN, &personal, "password", json!({"password": PASSWORD})).await;
        let account = login["account_id"].as_str().unwrap();
        assert!(browser.legacy.is_none());
        assert_eq!(browser.accounts().await, (sorted([&personal]), Some(account.to_owned())));

        // Browsers upgraded after signing in may already hold both cookies.
        browser.legacy = Some(legacy.clone());
        let response = if logout {
            browser.call("POST", "/v1/logout", None, None).await
        } else {
            browser.call("DELETE", &format!("/v1/accounts/{account}"), None, None).await
        };
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(browser.cookie.is_none() && browser.legacy.is_none());
        assert!(response.headers().get_all("set-cookie").iter().any(|header| {
            let cookie = header.to_str().unwrap();
            cookie.starts_with("pyratite_session=")
                && cookie.contains("Domain=oauth.test")
                && cookie.contains("Max-Age=0")
        }));
        assert_eq!(browser.whoami(None).await, StatusCode::UNAUTHORIZED);
    }
}

async fn signing_out_ends_the_browser_session(app: &Router) {
    for single in [true, false] {
        let mut browser = Browser::new(app);
        let (first, second, next) = (name(), name(), name());
        let mut account = browser.register(SIGN_IN, &first).await;
        if !single {
            let added = browser.register(ADD_ACCOUNT, &second).await;
            let kept = browser.cookie();
            let response = browser.call("POST", "/v1/logout", Some(&account), None).await;
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
            assert_eq!(browser.cookie(), kept, "another account is still signed in");
            assert_eq!(browser.whoami(Some(&added)).await, StatusCode::OK);
            account = added;
        }
        let old = browser.cookie();
        let response = if single {
            browser.call("POST", "/v1/logout", None, None).await
        } else {
            browser.call("DELETE", &format!("/v1/accounts/{account}"), None, None).await
        };
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(browser.cookie, None, "the cookie is cleared");
        assert_retired(&browser, &old, &[&account]).await;

        // The next login in this browser starts over.
        let account = browser.register(SIGN_IN, &next).await;
        assert_ne!(browser.cookie(), old);
        assert_eq!(browser.accounts().await, (sorted([&next]), Some(account.clone())));
        assert_eq!(browser.whoami(None).await, StatusCode::OK);
        assert_retired(&browser, &old, &[&account]).await;

        // A client left holding a retired cookie can still clear it.
        let mut stale = browser.holding(&old);
        let response = stale.call("POST", "/v1/logout-all", None, None).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(stale.cookie, None);
        assert_eq!(browser.whoami(None).await, StatusCode::OK);
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn signing_out_the_last_account_ends_the_browser_session() {
    let h = harness_mode(true, |s| s).await;
    signing_out_ends_the_browser_session(&h.app).await;
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn an_expired_account_does_not_keep_the_browser_session() {
    use pyratite_engine::schema::{browser_session_account as member, session};
    let h = harness_mode(true, |s| s).await;
    let mut browser = Browser::new(&h.app);
    let expired = browser.register(SIGN_IN, &name()).await;
    let live = browser.register(ADD_ACCOUNT, &name()).await;
    let expired: uuid::Uuid = expired.parse().unwrap();
    diesel::update(session::table.filter(session::id.eq_any(
        member::table
            .filter(member::account_id.eq(expired.db()))
            .select(member::session_id),
    )))
    .set(session::expires_at.eq(chrono::Utc::now()))
    .execute(&mut h.db().await)
    .await
    .unwrap();

    let old = browser.cookie();
    let response = browser.call("POST", "/v1/logout", Some(&live), None).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(browser.cookie, None);
    assert_retired(&browser, &old, &[&live]).await;
}

/// A login that leaves one account signed in makes it the default. Otherwise
/// the default stays as it is.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn the_only_account_signed_in_becomes_the_default() {
    let h = harness_mode(true, |s| s).await;
    let end = async |browser: &Browser, account: &str| {
        let account = Some(account.parse().unwrap());
        let session = h.engine.resolve_browser_session(&browser.token(), account).await.unwrap().1;
        h.engine.revoke_all_sessions(session.identity.id).await.unwrap();
    };
    let password = || json!({"password": PASSWORD});
    let account = |body: Value| body["account_id"].as_str().unwrap().to_owned();

    for swept in [false, true] {
        for login in [SIGN_IN, ADD_ACCOUNT] {
            // The same account again, then another one, after all have ended.
            let mut browser = Browser::new(&h.app);
            let (first, second) = (name(), name());
            let old = browser.register(SIGN_IN, &first).await;
            end(&browser, &old).await;
            if swept {
                h.engine.gc_expired_sessions().await.unwrap();
            }
            let again = account(browser.login(login, &first, "password", password()).await);
            assert_eq!(again == old, !swept);
            assert_eq!(browser.whoami(None).await, StatusCode::OK);
            assert_eq!(browser.accounts().await, (sorted([&first]), Some(again.clone())));
            end(&browser, &again).await;
            if swept {
                h.engine.gc_expired_sessions().await.unwrap();
            }
            let other = browser.register(login, &second).await;
            assert_eq!(browser.whoami(None).await, StatusCode::OK);
            assert_eq!(browser.accounts().await, (sorted([&second]), Some(other.clone())));

            // Next to a live default, a login leaves it alone.
            let back = account(browser.login(login, &first, "password", password()).await);
            assert_eq!(browser.accounts().await, (sorted([&first, &second]), Some(other.clone())));

            // Several accounts and no live default: still none, until chosen.
            end(&browser, &other).await;
            if swept {
                h.engine.gc_expired_sessions().await.unwrap();
            }
            let third = name();
            browser.register(login, &third).await;
            assert_eq!(browser.accounts().await, (sorted([&first, &third]), None));
            assert_eq!(browser.whoami(None).await, StatusCode::UNAUTHORIZED);
            let body = json!({"account_id": back});
            let response = browser.call("PUT", "/v1/accounts/default", None, Some(body)).await;
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
            assert_eq!(browser.whoami(None).await, StatusCode::OK);
        }
    }
}

/// Signing out everywhere also works with the token the last login replaced,
/// for a short time, and nothing else does.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn signing_out_everywhere_accepts_the_token_just_replaced() {
    use pyratite_engine::schema::browser_session as stored;
    let h = harness_mode(true, |s| s).await;
    let mut browser = Browser::new(&h.app);
    let mut accounts = vec![browser.register(SIGN_IN, &name()).await];
    let first = browser.cookie();
    accounts.push(browser.register(ADD_ACCOUNT, &name()).await);
    let second = browser.cookie();
    accounts.push(browser.register(ADD_ACCOUNT, &name()).await);
    let id: uuid::Uuid = stored::table
        .filter(stored::token_hash.eq(browser.token().hash()))
        .select(stored::id)
        .first(&mut h.db().await)
        .await
        .unwrap();
    let previous = async || {
        stored::table
            .find(id.db())
            .select((stored::previous_token_hash, stored::token_replaced_at))
            .first::<(Option<Vec<u8>>, Option<chrono::DateTime<chrono::Utc>>)>(&mut h.db().await)
            .await
            .unwrap()
    };
    let replaced_ago = async |minutes| {
        diesel::update(stored::table.find(id.db()))
            .set(stored::token_replaced_at.eq(chrono::Utc::now() - chrono::Duration::minutes(minutes)))
            .execute(&mut h.db().await)
            .await
            .unwrap();
    };
    let sign_out = async |cookie: &str| {
        let mut old = browser.holding(cookie);
        let response = old.call("POST", "/v1/logout-all", None, None).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(old.cookie, None);
    };
    let all: Vec<_> = accounts.iter().map(String::as_str).collect();

    // No other request accepts it.
    assert_retired(&browser, &second, &all).await;
    let mut old = browser.holding(&second);
    for (method, path, body) in [
        ("POST", "/v1/logout".to_owned(), None),
        ("DELETE", format!("/v1/accounts/{}", all[0]), None),
        ("PUT", "/v1/accounts/default".to_owned(), Some(json!({"account_id": all[0]}))),
    ] {
        let response = old.call(method, &path, None, body).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
    }

    // Neither an older token nor one replaced a while ago signs anyone out.
    sign_out(&first).await;
    replaced_ago(6).await;
    sign_out(&second).await;
    for account in &all {
        assert_eq!(browser.clone().whoami(Some(account)).await, StatusCode::OK);
    }

    // The sweep forgets the hash once it is of no use, and not before.
    replaced_ago(4).await;
    h.engine.gc_expired_sessions().await.unwrap();
    assert!(previous().await.0.is_some());
    replaced_ago(6).await;
    h.engine.gc_expired_sessions().await.unwrap();
    assert_eq!(previous().await, (None, None));

    let old = browser.cookie();
    accounts.push(browser.register(ADD_ACCOUNT, &name()).await);
    let mut sessions = Vec::new();
    for account in &accounts {
        let account = Some(account.parse().unwrap());
        sessions.push(h.engine.resolve_browser_session(&browser.token(), account).await.unwrap().1);
    }
    let mut stale = browser.holding(&old);
    let response = stale.call("POST", "/v1/logout-all", None, None).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(stale.cookie, None);
    for account in &accounts {
        assert_eq!(browser.whoami(Some(account)).await, StatusCode::UNAUTHORIZED);
    }
    use pyratite_engine::schema::session;
    for ended in sessions {
        let revoked = session::table
            .find(ended.id.as_uuid().db())
            .select(session::revoked_at)
            .first::<Option<chrono::DateTime<chrono::Utc>>>(&mut h.db().await)
            .await
            .unwrap();
        assert!(revoked.is_some());
    }
    assert_eq!(previous().await, (None, None));
}

/// A logout that has to wait for a login still finds the browser session once
/// the login has replaced the token.
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a live Postgres via DATABASE_URL"]
async fn signing_out_everywhere_waits_for_a_login_in_progress() {
    use diesel::connection::SimpleConnection;
    let h = harness_mode(true, |s| s).await;
    let mut browser = Browser::new(&h.app);
    browser.register(SIGN_IN, &name()).await;
    let old = browser.token();
    let mut login = test_db::connect(&h.database_url);
    login
        .batch_execute(&format!(
            "BEGIN; UPDATE pyratite.browser_session
                SET token_hash = sha256('{}'::bytea), previous_token_hash = token_hash, token_replaced_at = now()
              WHERE token_hash = sha256('{}'::bytea)",
            name(),
            old.expose_secret(),
        ))
        .unwrap();
    let session = h.engine.resolve_browser_session(&old, None).await.unwrap().1;
    let logout = tokio::spawn({
        let (engine, old) = (h.engine.clone(), old.clone());
        async move { engine.logout_browser(&old).await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!logout.is_finished());
    login.batch_execute("COMMIT").unwrap();
    logout.await.unwrap().unwrap();
    use pyratite_engine::schema::session as stored;
    let revoked = stored::table
        .find(session.id.as_uuid().db())
        .select(stored::revoked_at)
        .first::<Option<chrono::DateTime<chrono::Utc>>>(&mut h.db().await)
        .await
        .unwrap();
    assert!(revoked.is_some());
}

/// Two tabs finish at once with the same cookie. One login completes; the
/// other is refused and completes once repeated with the browser's new cookie.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn simultaneous_logins_complete_one_at_a_time() {
    let h = harness_mode(true, |s| s).await;
    let mut browser = Browser::new(&h.app);
    let first = name();
    browser.register(SIGN_IN, &first).await;
    let directory = h.engine.list_directories().await.unwrap()[0].id;
    let password = || Password::new(PASSWORD.to_owned().into()).unwrap();

    for _ in 0..5 {
        let old = browser.token();
        let mut tabs = Vec::new();
        for _ in 0..2 {
            let name = Username::new(&name()).unwrap();
            let identity = h.engine.create_identity(directory, &name, "Tab").await.unwrap();
            h.engine.set_password(identity.id, &password()).await.unwrap();
            let flow = h.engine.create_browser_login_flow(None, true, Some(&old), None).await.unwrap();
            h.engine
                .identify_login_flow(&flow.id, &flow.csrf_token, name.as_str(), Some(directory))
                .await
                .unwrap();
            tabs.push((flow, name));
        }
        let finish = async |flow: &str, csrf: &str, name: &Username, token: &BrowserSessionToken| {
            let (_, proof) = h
                .engine
                .verify_login_password_in_directory(Some(directory), name, &password())
                .await
                .unwrap();
            let (engine, token) = (h.engine.clone(), token.clone());
            let (flow, csrf) = (flow.to_owned(), csrf.to_owned());
            tokio::spawn(async move {
                engine
                    .finish_login_flow(
                        &flow, &csrf, Some(&token), None, true,
                        VerifiedLogin::Password(proof), "authenticate", None,
                    )
                    .await
            })
        };
        let mut running = Vec::new();
        for (flow, name) in &tabs {
            running.push(finish(&flow.id, &flow.csrf_token, name, &old).await);
        }
        let mut winner = None;
        let mut loser = None;
        for (running, tab) in running.into_iter().zip(&tabs) {
            match running.await.unwrap() {
                Ok(login) => assert!(winner.replace(login).is_none(), "both logins completed"),
                Err(AuthError::InvalidToken) => assert!(loser.replace(tab).is_none(), "neither login completed"),
                Err(error) => panic!("unexpected login error: {error}"),
            }
        }
        let current = winner.unwrap().browser_cookie.unwrap().token;
        let (flow, name) = loser.unwrap();
        let repeated = finish(&flow.id, &flow.csrf_token, name, &current).await.await.unwrap().unwrap();
        for stale in [&old, &current] {
            assert!(h.engine.list_browser_accounts(stale).await.unwrap().accounts.is_empty());
        }
        let latest = repeated.browser_cookie.unwrap().token;
        browser.cookie = Some(format!("pyratite_browser={}", latest.expose_secret()));
        let (names, _) = browser.accounts().await;
        for (_, tab) in &tabs {
            assert!(names.iter().any(|name| name == tab.as_str()));
        }
        assert!(names.contains(&first));
    }
}
