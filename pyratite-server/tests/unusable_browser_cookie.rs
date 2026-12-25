//! A browser cookie that names no live browser session does not stand in the
//! way of signing in, and grants nothing.
mod oauth_support;

use std::collections::BTreeMap;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
};
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use oauth_support::*;
use pyratite_engine::{AuthMethod, BrowserSessionToken, IdentityId, Password, Username, db::ToDb};
use serde_json::{Value, json};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";
const SIGN_IN: &str = "/v1/login";
const ADD_ACCOUNT: &str = "/v1/login?intent=add_account";
const BROWSER: &str = "pyratite_browser";
const SESSION: &str = "pyratite_session";

/// A cookie jar that, like a browser's, keeps a host-only cookie apart from
/// one of the same name set for the whole domain.
#[derive(Clone, Default)]
struct Client(BTreeMap<(String, bool), String>);

impl Client {
    fn with(mut self, name: &str, host_only: bool, value: &str) -> Self {
        self.0
            .insert((name.to_owned(), host_only), value.to_owned());
        self
    }

    fn values(&self, name: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|((n, _), _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    async fn call(
        &mut self,
        h: &Harness,
        method: &str,
        path: &str,
        account: Option<&str>,
        body: Value,
    ) -> Response {
        let cookies: Vec<_> = self
            .0
            .iter()
            .map(|((name, _), value)| format!("{name}={value}"))
            .collect();
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", AUTH_UI_ORIGIN)
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .header("x-pyratite-csrf", "1")
            .header("cookie", cookies.join("; "));
        if let Some(account) = account {
            request = request.header("x-pyratite-account", account);
        }
        let response = h
            .app
            .clone()
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        for header in response.headers().get_all("set-cookie") {
            let header = header.to_str().unwrap();
            let (name, value) = header.split(';').next().unwrap().split_once('=').unwrap();
            if !name.starts_with("pyratite_") {
                continue;
            }
            let key = (name.to_owned(), !header.contains("Domain="));
            if header.contains("Max-Age=0") {
                self.0.remove(&key);
            } else {
                self.0.insert(key, value.to_owned());
            }
        }
        response
    }

    async fn start(&mut self, h: &Harness) -> (String, Value) {
        let response = self.call(h, "GET", SIGN_IN, None, json!({})).await;
        assert_eq!(response.status(), StatusCode::OK, "start");
        let flow = body_json(response).await;
        (
            format!("/v1/flows/{}", flow["flow_id"].as_str().unwrap()),
            flow["csrf_token"].clone(),
        )
    }

    /// Every request of a sign-in, the last being the final one of `steps`.
    async fn sign_in(&mut self, h: &Harness, name: &str, steps: &[(&str, Value)]) -> Value {
        let (path, csrf) = self.start(h).await;
        let response = self.call(h, "GET", &path, None, json!({})).await;
        assert_eq!(response.status(), StatusCode::OK, "get");
        let identify = ("identify", json!({"identifier": name}));
        let mut completed = Value::Null;
        for (step, body) in [&identify].into_iter().chain(steps) {
            let mut body = body.clone();
            body["csrf_token"] = csrf.clone();
            let response = self
                .call(h, "POST", &format!("{path}/{step}"), None, body)
                .await;
            assert!(
                response.status().is_success(),
                "{step}: {}",
                response.status()
            );
            completed = body_json(response).await;
        }
        completed
    }

    async fn whoami(&mut self, h: &Harness, account: Option<&str>) -> Option<String> {
        let response = self.call(h, "GET", "/v1/whoami", account, json!({})).await;
        if response.status() == StatusCode::UNAUTHORIZED {
            return None;
        }
        assert_eq!(response.status(), StatusCode::OK);
        Some(
            body_json(response).await["identity"]["username"]
                .as_str()
                .unwrap()
                .to_owned(),
        )
    }
}

fn name() -> String {
    uuid::Uuid::now_v7().simple().to_string()
}

async fn user(h: &Harness) -> (String, IdentityId) {
    let name = name();
    let directory = h.engine.list_directories().await.unwrap()[0].id;
    let username = Username::new(&name).unwrap();
    let id = h
        .engine
        .create_identity(directory, &username, "Test")
        .await
        .unwrap()
        .id;
    let password = Password::new(PASSWORD.to_owned().into()).unwrap();
    h.engine.set_password(id, &password).await.unwrap();
    (name, id)
}

fn password() -> (&'static str, Value) {
    ("password", json!({"password": PASSWORD}))
}

/// A cookie value whose browser session holds one account, and that account.
async fn live(h: &Harness) -> (String, String) {
    let mut client = Client::default();
    let (name, _) = user(h).await;
    let account = client.sign_in(h, &name, &[password()]).await["account_id"].clone();
    (
        client.values(BROWSER)[0].to_owned(),
        account.as_str().unwrap().to_owned(),
    )
}

async fn expired(h: &Harness) -> (String, String) {
    use pyratite_engine::schema::browser_session as stored;
    let (value, account) = live(h).await;
    let now = chrono::Utc::now();
    diesel::update(
        stored::table
            .filter(stored::token_hash.eq(BrowserSessionToken::from_raw(&value).unwrap().hash())),
    )
    .set((
        stored::issued_at.eq(now - chrono::Duration::hours(720)),
        stored::expires_at.eq(now - chrono::Duration::seconds(1)),
    ))
    .execute(&mut h.db().await)
    .await
    .unwrap();
    (value, account)
}

async fn revoked(h: &Harness) -> (String, String) {
    let (value, account) = live(h).await;
    h.engine
        .logout_browser(&BrowserSessionToken::from_raw(&value).unwrap())
        .await
        .unwrap();
    (value, account)
}

fn unknown() -> String {
    BrowserSessionToken::generate().expose_secret().to_owned()
}

#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn signing_in_replaces_an_unusable_cookie() {
    let h = harness_mode(true, |s| s).await;
    let ((expired, old), (revoked, gone)) = (expired(&h).await, revoked(&h).await);
    let clean = Client::default();
    let cases = [
        clean.clone().with(BROWSER, false, &unknown()),
        clean.clone().with(BROWSER, false, &expired),
        clean.clone().with(BROWSER, false, &revoked),
        clean.clone().with(BROWSER, false, "malformed"),
        clean.clone().with(BROWSER, false, ""),
        clean.clone().with(BROWSER, true, &unknown()),
        // Two cookies of the name, as after a change of cookie domain.
        clean
            .clone()
            .with(BROWSER, true, &unknown())
            .with(BROWSER, false, &expired),
        clean
            .clone()
            .with(BROWSER, true, "malformed")
            .with(BROWSER, false, &live(&h).await.0),
    ];

    // Each way to complete a login, with a user who has every factor.
    let (name, id) = user(&h).await;
    let session = h
        .engine
        .mint_session(id, AuthMethod::Password)
        .await
        .unwrap();
    let mut owner = clean
        .clone()
        .with(SESSION, false, session.token.expose_secret());
    let response = owner
        .call(
            &h,
            "POST",
            "/v1/factors/passphrase",
            None,
            json!({"step_up": PASSWORD}),
        )
        .await;
    let phrase = body_json(response).await["passphrase"].clone();
    let response = owner
        .call(
            &h,
            "POST",
            "/v1/factors/passphrase/confirm",
            None,
            json!({"passphrase": phrase}),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let enrolled = h.engine.begin_totp_enrollment(id).await.unwrap();
    let secret = totp_rs::Secret::Encoded(enrolled.secret_base32)
        .to_bytes()
        .unwrap();
    let totp =
        totp_rs::TOTP::new_unchecked(totp_rs::Algorithm::SHA1, 6, 1, 30, secret, None, "t".into());
    let now = chrono::Utc::now().timestamp() as u64;
    h.engine
        .confirm_totp(id, &totp.generate(now))
        .await
        .unwrap();
    let new = self::name();
    let plain = user(&h).await.0;
    let logins = [
        (&plain, vec![password()]),
        (&new, vec![("register", json!({"password": PASSWORD}))]),
        (&name, vec![("passphrase", json!({"passphrase": phrase}))]),
        (
            &name,
            vec![
                password(),
                ("totp", json!({"code": totp.generate(now + 30)})),
            ],
        ),
        (
            &name,
            vec![(
                "recover",
                json!({"passphrase": phrase, "new_password": "another good password"}),
            )],
        ),
        (&plain, vec![password()]),
        (&plain, vec![password()]),
        (&plain, vec![password()]),
    ];

    for (i, (mut client, (name, steps))) in cases.into_iter().zip(logins).enumerate() {
        // It grants nothing, even next to a valid session of the older kind.
        let own = h
            .engine
            .mint_session(id, AuthMethod::Password)
            .await
            .unwrap();
        for mut client in [
            client.clone(),
            client
                .clone()
                .with(SESSION, false, own.token.expose_secret()),
        ] {
            let response = client.call(&h, "GET", ADD_ACCOUNT, None, json!({})).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{i}");
            for account in [None, Some(old.as_str()), Some(gone.as_str())] {
                assert_eq!(client.whoami(&h, account).await, None, "{i}");
            }
        }

        let account = client.sign_in(&h, name, &steps).await["account_id"].clone();
        assert_eq!(client.values(BROWSER).len(), 1, "{i}");
        assert_eq!(client.whoami(&h, None).await.as_ref(), Some(name), "{i}");
        assert_eq!(
            client.whoami(&h, account.as_str()).await.as_ref(),
            Some(name),
            "{i}"
        );
        let response = client
            .call(&h, "GET", "/v1/accounts", None, json!({}))
            .await;
        let list = body_json(response).await;
        assert_eq!(list["accounts"].as_array().unwrap().len(), 1, "{i}");
        assert_eq!(list["default_account_id"], account, "{i}");
        let response = client.call(&h, "GET", ADD_ACCOUNT, None, json!({})).await;
        assert_eq!(response.status(), StatusCode::OK, "{i}");
    }
}

/// With multi-account off there is no use for any browser cookie, live or not.
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn signing_in_without_multi_account_drops_the_cookie() {
    let multi = harness_mode(true, |s| s).await;
    let h = harness_at(multi.database_url.clone(), false, |s| s).await;
    let clean = Client::default();
    let cases = [
        clean.clone().with(BROWSER, true, &live(&multi).await.0),
        clean.clone().with(BROWSER, false, &live(&multi).await.0),
        clean.clone().with(BROWSER, false, &expired(&multi).await.0),
        clean.clone().with(BROWSER, false, &revoked(&multi).await.0),
        clean.clone().with(BROWSER, false, &unknown()),
        clean.clone().with(BROWSER, false, "malformed"),
        clean
            .with(BROWSER, true, &unknown())
            .with(BROWSER, false, &live(&multi).await.0),
    ];
    for (i, mut client) in cases.into_iter().enumerate() {
        let response = client.call(&h, "GET", ADD_ACCOUNT, None, json!({})).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{i}");
        let (name, _) = user(&h).await;
        client.sign_in(&h, &name, &[password()]).await;
        assert!(client.values(BROWSER).is_empty(), "{i}");
        assert_eq!(client.values(SESSION).len(), 1, "{i}");
        assert_eq!(client.whoami(&h, None).await.as_ref(), Some(&name), "{i}");
        let response = client.call(&h, "POST", "/v1/logout", None, json!({})).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT, "{i}");
        for cookie in [BROWSER, SESSION] {
            assert!(client.values(cookie).is_empty(), "{i}");
        }
    }
}

/// What a cookie may do is decided by the flow it is sent to.
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn a_flow_stays_with_the_browser_session_it_started_in() {
    let h = harness_mode(true, |s| s).await;
    let get = async |mut client: Client, path: &str| {
        client.call(&h, "GET", path, None, json!({})).await.status()
    };

    // Started without a cookie: a dead one changes nothing, a live one does.
    let (path, _) = Client::default().start(&h).await;
    let (cookie, _) = live(&h).await;
    let live = Client::default().with(BROWSER, false, &cookie);
    let dead = Client::default().with(BROWSER, false, &unknown());
    assert_eq!(get(dead.clone(), &path).await, StatusCode::OK);
    assert_eq!(get(live.clone(), &path).await, StatusCode::UNAUTHORIZED);

    // Started in a browser session: only there, and only while it lasts.
    let (path, _) = live.clone().start(&h).await;
    assert_eq!(get(live.clone(), &path).await, StatusCode::OK);
    assert_eq!(get(dead, &path).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        get(Client::default(), &path).await,
        StatusCode::UNAUTHORIZED
    );
    h.engine
        .logout_browser(&BrowserSessionToken::from_raw(&cookie).unwrap())
        .await
        .unwrap();
    assert_eq!(get(live.clone(), &path).await, StatusCode::UNAUTHORIZED);
    let (name, _) = user(&h).await;
    let mut again = live;
    again.sign_in(&h, &name, &[password()]).await;
    assert_eq!(again.whoami(&h, None).await, Some(name));

    // The same for an account added next to a session of the older kind.
    let (_, id) = user(&h).await;
    let session = h
        .engine
        .mint_session(id, AuthMethod::Password)
        .await
        .unwrap();
    let mut client = Client::default().with(SESSION, false, session.token.expose_secret());
    let response = client.call(&h, "GET", ADD_ACCOUNT, None, json!({})).await;
    let path = format!(
        "/v1/flows/{}",
        body_json(response).await["flow_id"].as_str().unwrap()
    );
    assert_eq!(get(client.clone(), &path).await, StatusCode::OK);
    let client = client.with(BROWSER, false, &unknown());
    assert_eq!(get(client, &path).await, StatusCode::UNAUTHORIZED);
}

/// An app that sends the user to sign in gets the same treatment.
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn an_oauth_sign_in_replaces_an_unusable_cookie() {
    let h = harness_mode(true, |s| s).await;
    let client_id = h.client(true).await;
    let cases = [
        Client::default().with(BROWSER, true, &unknown()),
        Client::default().with(BROWSER, false, &unknown()),
        Client::default().with(BROWSER, false, "malformed"),
        Client::default()
            .with(BROWSER, true, &unknown())
            .with(BROWSER, false, &unknown()),
    ];
    for (i, mut client) in cases.into_iter().enumerate() {
        let uri = h.authorize_uri(
            &client_id,
            &Pkce::generate(),
            Some(&h.resource_uri),
            Some("mcp:read"),
        );
        let response = client.call(&h, "GET", &uri, None, json!({})).await;
        assert!(
            response.status().is_redirection(),
            "{i}: {}",
            response.status()
        );
        let flow = query_param(&location(&response), "flow").expect("a login flow");
        let path = format!("/v1/flows/{flow}");
        let response = client.call(&h, "GET", &path, None, json!({})).await;
        assert_eq!(response.status(), StatusCode::OK, "{i}");
        let flow = body_json(response).await;
        let (name, _) = user(&h).await;
        let mut completed = Value::Null;
        for (step, mut body) in [("identify", json!({"identifier": name})), password()] {
            body["csrf_token"] = flow["csrf_token"].clone();
            let response = client
                .call(&h, "POST", &format!("{path}/{step}"), None, body)
                .await;
            assert_eq!(response.status(), StatusCode::OK, "{i}: {step}");
            completed = body_json(response).await;
        }
        let resume = url::Url::parse(completed["return_to"].as_str().unwrap()).unwrap();
        let response = client.call(&h, "GET", resume.path(), None, json!({})).await;
        assert!(
            query_param(&location(&response), "code").is_some(),
            "{i}: {}",
            location(&response)
        );
    }
}
