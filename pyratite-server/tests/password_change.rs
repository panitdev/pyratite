//! Setting a new password ends all access the identity had, in the same
//! transaction, however the password is set.
mod oauth_support;

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
};
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use oauth_support::*;
use pyratite_engine::{
    AuthError, AuthMethod, AuthorizationCode, IdentityId, Password, RefreshToken, Username,
    VerifiedLogin,
    audit::AuditActor,
    oauth::{AuthorizationGrant, AuthorizationSession, RefreshGrant},
};
use serde_json::{Value, json};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "a completely new password";
const HOUR: Duration = Duration::from_secs(3600);

/// A browser keeping the two session cookies.
#[derive(Default)]
struct Browser(BTreeMap<String, String>);

impl Browser {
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
            .map(|(name, value)| format!("{name}={value}"))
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
            if header.contains("Max-Age=0") {
                self.0.remove(name);
            } else {
                self.0.insert(name.into(), value.into());
            }
        }
        response
    }

    /// Runs a login whose last step is `step`; returns its response.
    async fn login(
        &mut self,
        h: &Harness,
        start: &str,
        name: &str,
        step: &str,
        mut body: Value,
    ) -> Response {
        let flow = body_json(self.call(h, "GET", start, None, json!({})).await).await;
        let path = format!("/v1/flows/{}", flow["flow_id"].as_str().unwrap());
        let csrf = &flow["csrf_token"];
        let identify = json!({"identifier": name, "csrf_token": csrf});
        let response = self
            .call(h, "POST", &format!("{path}/identify"), None, identify)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        body["csrf_token"] = csrf.clone();
        self.call(h, "POST", &format!("{path}/{step}"), None, body)
            .await
    }

    /// The names of the session cookies held, leaving out those of login flows.
    fn sessions(&self) -> Vec<&str> {
        self.0
            .keys()
            .map(String::as_str)
            .filter(|name| !name.starts_with("pyratite_flow_"))
            .collect()
    }

    async fn sign_in(&mut self, h: &Harness, start: &str, name: &str, password: &str) -> Value {
        let response = self
            .login(h, start, name, "password", json!({"password": password}))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        body_json(response).await
    }

    async fn whoami(&mut self, h: &Harness, account: Option<&str>) -> StatusCode {
        self.call(h, "GET", "/v1/whoami", account, json!({}))
            .await
            .status()
    }

    async fn change_password(
        &mut self,
        h: &Harness,
        account: Option<&str>,
        step_up: &str,
    ) -> Response {
        let body = json!({"step_up": step_up, "new_password": NEW_PASSWORD});
        self.call(h, "POST", "/v1/account/password", account, body)
            .await
    }
}

fn password(value: &str) -> Password {
    Password::new(value.to_owned().into()).unwrap()
}

/// An identity signed in twice outside any browser under test, with a refresh
/// token, an unredeemed code and an undecided consent request.
struct Access {
    name: Username,
    id: IdentityId,
    sessions: Vec<pyratite_engine::IssuedSession>,
    client: String,
    refresh: RefreshToken,
    code: AuthorizationCode,
    consent_flow: String,
}

fn grant(h: &Harness, client: &str, session: &pyratite_engine::Session) -> AuthorizationGrant {
    AuthorizationGrant {
        client_id: client.to_owned(),
        identity_id: session.identity.id,
        session_id: *session.id.as_uuid(),
        registration_id: h.registration_id,
        resource_uri: h.resource_uri.clone(),
        redirect_uri: CLIENT_REDIRECT.into(),
        scopes: vec!["mcp:read".into()],
        code_challenge: Pkce::generate().challenge,
        code_challenge_method: "S256".into(),
        nonce: None,
    }
}

fn refresh_grant(grant: &AuthorizationGrant) -> RefreshGrant {
    RefreshGrant {
        client_id: grant.client_id.clone(),
        identity_id: grant.identity_id,
        session_id: grant.session_id,
        registration_id: grant.registration_id,
        resource_uri: grant.resource_uri.clone(),
        scopes: grant.scopes.clone(),
        family_id: uuid::Uuid::new_v4(),
    }
}

impl Access {
    async fn new(h: &Harness) -> Self {
        let name = Username::new(&uuid::Uuid::now_v7().simple().to_string()).unwrap();
        let directory = h.engine.list_directories().await.unwrap()[0].id;
        let id = h
            .engine
            .create_identity(directory, &name, "Test")
            .await
            .unwrap()
            .id;
        h.engine
            .set_password(id, &password(PASSWORD))
            .await
            .unwrap();
        let mut sessions = Vec::new();
        for _ in 0..2 {
            sessions.push(
                h.engine
                    .mint_session(id, AuthMethod::Password)
                    .await
                    .unwrap(),
            );
        }
        let client = h.client(true).await;
        let grant = grant(h, &client, &sessions[1].session);
        let refresh = h
            .engine
            .issue_refresh_token(&refresh_grant(&grant), HOUR)
            .await
            .unwrap();
        let binding = AuthorizationSession::Legacy(sessions[1].token.clone());
        let code = h
            .engine
            .mint_authorization_code(&grant, &binding, None)
            .await
            .unwrap();
        let third_party = h.client(false).await;
        let uri = h.authorize_uri(
            &third_party,
            &Pkce::generate(),
            Some(&h.resource_uri),
            Some("mcp:read"),
        );
        let screen = h.get(&uri, Some(sessions[1].token.expose_secret())).await;
        let consent_flow = query_param(&location(&screen), "consent_flow").unwrap();
        Self {
            name,
            id,
            sessions,
            client,
            refresh,
            code,
            consent_flow,
        }
    }

    async fn assert_ended(&self, h: &Harness) {
        for issued in &self.sessions {
            assert!(matches!(
                h.engine.verify_session(&issued.token).await,
                Err(AuthError::InvalidToken)
            ));
        }
        assert!(matches!(
            h.engine
                .rotate_refresh_token(&self.refresh, &self.client, HOUR, None, None)
                .await,
            Err(AuthError::InvalidToken)
        ));
        assert!(matches!(
            h.engine
                .consume_authorization_code(&self.code, &self.client)
                .await,
            Err(AuthError::InvalidToken)
        ));
        assert!(
            !h.engine
                .oauth_grant_is_live(&self.client, self.id, h.registration_id)
                .await
                .unwrap()
        );
        assert!(h.engine.get_consent_flow(&self.consent_flow).await.is_err());
        let old = h
            .engine
            .verify_password_by_id(self.id, &password(PASSWORD))
            .await;
        assert!(matches!(old, Err(AuthError::InvalidCredentials)));
        h.engine
            .verify_password_by_id(self.id, &password(NEW_PASSWORD))
            .await
            .unwrap();
    }
}

fn reread(token: &RefreshToken) -> RefreshToken {
    RefreshToken::from_raw(token.expose_secret()).unwrap()
}

/// The details of the identity's audit entries for `action`.
async fn audited(h: &Harness, action: &str, id: IdentityId) -> Vec<Value> {
    use pyratite_engine::schema::audit_log;
    audit_log::table
        .filter(audit_log::action.eq(action))
        .select((audit_log::actor, audit_log::subject, audit_log::detail))
        .load::<(Value, Value, Option<Value>)>(&mut h.db().await)
        .await
        .unwrap()
        .into_iter()
        .filter(|(actor, subject, _)| {
            actor["id"] == id.to_string() || subject["identity_id"] == id.to_string()
        })
        .map(|(_, _, detail)| detail.unwrap())
        .collect()
}

async fn enroll_passphrase(h: &Harness, access: &Access) -> String {
    let mut browser = Browser::default();
    let token = access.sessions[0].token.expose_secret().to_owned();
    browser.0.insert("pyratite_session".into(), token);
    let response = browser
        .call(
            h,
            "POST",
            "/v1/factors/passphrase",
            None,
            json!({"step_up": PASSWORD}),
        )
        .await;
    let phrase = body_json(response).await["passphrase"]
        .as_str()
        .unwrap()
        .to_owned();
    let body = json!({"passphrase": phrase});
    let response = browser
        .call(h, "POST", "/v1/factors/passphrase/confirm", None, body)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    phrase
}

#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn a_password_change_ends_all_access() {
    let h = harness().await;
    let access = Access::new(&h).await;
    let mut browser = Browser::default();
    browser
        .sign_in(&h, "/v1/login", access.name.as_str(), PASSWORD)
        .await;

    // A refused change ends nothing.
    let refused = browser.change_password(&h, None, "not the password").await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert!(!refused.headers().contains_key("set-cookie"));
    assert_eq!(browser.whoami(&h, None).await, StatusCode::OK);
    h.engine
        .verify_session(&access.sessions[0].token)
        .await
        .unwrap();

    let used = Browser(browser.0.clone());
    let response = browser.change_password(&h, None, PASSWORD).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(browser.sessions().is_empty(), "the session cookie is cleared");
    assert_eq!({ used }.whoami(&h, None).await, StatusCode::UNAUTHORIZED);
    access.assert_ended(&h).await;
    let ended = json!({
        "sessions_revoked": 3, "refresh_tokens_revoked": 1,
        "codes_removed": 1, "consent_flows_removed": 1,
    });
    assert_eq!(audited(&h, "change_password", access.id).await, [ended]);

    browser
        .sign_in(&h, "/v1/login", access.name.as_str(), NEW_PASSWORD)
        .await;
    assert_eq!(browser.whoami(&h, None).await, StatusCode::OK);
}

#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn recovery_ends_all_access_and_signs_in() {
    for multi_account in [false, true] {
        let h = harness_mode(multi_account, |s| s).await;
        let access = Access::new(&h).await;
        let phrase = enroll_passphrase(&h, &access).await;
        let mut browser = Browser::default();
        // In multi-account mode the browser already holds this account.
        let mut before = None;
        if multi_account {
            before = Some(
                browser
                    .sign_in(&h, "/v1/login", access.name.as_str(), PASSWORD)
                    .await,
            );
        }
        let body = json!({"passphrase": phrase, "new_password": NEW_PASSWORD});
        let response = browser
            .login(&h, "/v1/login", access.name.as_str(), "recover", body)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let after = body_json(response).await;
        if let Some(before) = before {
            assert_eq!(before["account_id"], after["account_id"]);
            assert_ne!(before["session"]["id"], after["session"]["id"]);
        }
        assert_eq!(browser.whoami(&h, None).await, StatusCode::OK);
        access.assert_ended(&h).await;
        let entries = audited(&h, "password_reset", access.id).await;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["factors"], json!(["passphrase"]));
        assert_eq!(
            entries[0]["ended"]["sessions_revoked"],
            2 + multi_account as u64
        );
    }
}

#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn an_operator_reset_ends_all_access() {
    let h = harness().await;
    let access = Access::new(&h).await;
    let identity = h.engine.get_identity(access.id).await.unwrap();
    h.engine
        .reset_password(
            AuditActor::Operator {
                name: "test".into(),
            },
            &identity,
            &password(NEW_PASSWORD),
        )
        .await
        .unwrap();
    access.assert_ended(&h).await;
    assert_eq!(audited(&h, "reset_password", access.id).await.len(), 1);
}

#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn a_password_change_keeps_the_other_accounts_in_the_browser() {
    let h = harness_mode(true, |s| s).await;
    let (first, second) = (Access::new(&h).await, Access::new(&h).await);
    let mut browser = Browser::default();
    let work = browser
        .sign_in(&h, "/v1/login", first.name.as_str(), PASSWORD)
        .await["account_id"]
        .clone();
    let add = "/v1/login?intent=add_account";
    let personal = browser
        .sign_in(&h, add, second.name.as_str(), PASSWORD)
        .await["account_id"]
        .clone();
    let (work, personal) = (work.as_str().unwrap(), personal.as_str().unwrap());
    let mut elsewhere = Browser::default();
    elsewhere
        .sign_in(&h, "/v1/login", first.name.as_str(), PASSWORD)
        .await;
    // An unused cookie from before multi-account sessions goes as well.
    browser.0.insert("pyratite_session".into(), "unused".into());

    let cookie = browser.0["pyratite_browser"].clone();
    let response = browser.change_password(&h, None, PASSWORD).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    first.assert_ended(&h).await;
    assert_eq!(browser.sessions(), ["pyratite_browser"]);
    assert_eq!(browser.0["pyratite_browser"], cookie);
    assert_eq!(
        browser.whoami(&h, Some(work)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(browser.whoami(&h, None).await, StatusCode::UNAUTHORIZED);
    assert_eq!(browser.whoami(&h, Some(personal)).await, StatusCode::OK);
    h.engine
        .verify_session(&second.sessions[0].token)
        .await
        .unwrap();

    // Signing in again restores the same account, still the default, here
    // and in a browser that held only this one.
    let again = browser
        .sign_in(&h, add, first.name.as_str(), NEW_PASSWORD)
        .await;
    assert_eq!(again["account_id"], work);
    assert_eq!(browser.whoami(&h, None).await, StatusCode::OK);
    assert_eq!(elsewhere.whoami(&h, None).await, StatusCode::UNAUTHORIZED);
    elsewhere
        .sign_in(&h, "/v1/login", first.name.as_str(), NEW_PASSWORD)
        .await;
    assert_eq!(elsewhere.whoami(&h, None).await, StatusCode::OK);

    // The only account: the browser session ends with it.
    let mut single = Browser::default();
    let id = single
        .sign_in(&h, "/v1/login", second.name.as_str(), PASSWORD)
        .await["account_id"]
        .clone();
    let old = single.0.clone();
    let response = single.change_password(&h, id.as_str(), PASSWORD).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(single.sessions().is_empty(), "both cookies are cleared");
    let login = Browser(old)
        .call(&h, "GET", add, None, json!({}))
        .await;
    assert_eq!(
        login.status(),
        StatusCode::UNAUTHORIZED,
        "the browser session is revoked"
    );
    second.assert_ended(&h).await;
}

/// Everything here passed its credential check before the change.
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn work_begun_before_a_password_change_cannot_finish() {
    let h = harness().await;
    let access = Access::new(&h).await;
    let engine = &h.engine;
    let phrase = enroll_passphrase(&h, &access).await;
    let directory = Some(engine.list_directories().await.unwrap()[0].id);
    let mut proofs = Vec::new();
    for _ in 0..2 {
        let (_, proof) = engine
            .verify_login_passphrase_in_directory(directory, &access.name, &phrase)
            .await
            .unwrap();
        proofs.push(proof);
    }
    let (_, by_password) = engine
        .verify_login_password_in_directory(directory, &access.name, &password(PASSWORD))
        .await
        .unwrap();
    let recover = VerifiedLogin::Recover(proofs.pop().unwrap(), password("some other password"));
    let logins = [
        VerifiedLogin::Passphrase(proofs.pop().unwrap()),
        recover,
        VerifiedLogin::Password(by_password),
    ];
    let session = &access.sessions[1];
    let redeemed = grant(&h, &access.client, &session.session);
    let binding = AuthorizationSession::Legacy(session.token.clone());
    let code = engine
        .mint_authorization_code(&redeemed, &binding, None)
        .await
        .unwrap();
    engine
        .consume_authorization_code(&code, &access.client)
        .await
        .unwrap();

    engine
        .change_password(&access.sessions[0].session, None, &password(NEW_PASSWORD))
        .await
        .unwrap();

    for login in logins {
        let flow = engine.create_login_flow(None).await.unwrap();
        engine
            .identify_login_flow(&flow.id, &flow.csrf_token, access.name.as_str(), directory)
            .await
            .unwrap();
        let result = engine
            .finish_login_flow(
                &flow.id,
                &flow.csrf_token,
                None,
                None,
                false,
                login,
                "test",
                None,
            )
            .await;
        assert!(matches!(result, Err(AuthError::InvalidCredentials)));
    }
    let result = engine
        .issue_refresh_token(&refresh_grant(&redeemed), HOUR)
        .await;
    assert!(matches!(result, Err(AuthError::InvalidToken)));
    let result = engine
        .mint_authorization_code(&redeemed, &binding, None)
        .await;
    assert!(matches!(result, Err(AuthError::InvalidToken)));
    let result = engine
        .change_password(&session.session, None, &password("some other password"))
        .await;
    assert!(matches!(result, Err(AuthError::InvalidToken)));
    access.assert_ended(&h).await;

    // The passphrase itself still signs in.
    let mut browser = Browser::default();
    let response = browser
        .login(
            &h,
            "/v1/login",
            access.name.as_str(),
            "passphrase",
            json!({"passphrase": phrase}),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
}

/// Both kinds of login waiting for a TOTP code: the browser flow and a direct
/// password login.
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn a_login_awaiting_its_code_does_not_survive_a_new_password() {
    use pyratite_engine::DirectCaller::Provider;
    for recover in [false, true] {
        let h = harness().await;
        let access = Access::new(&h).await;
        let phrase = enroll_passphrase(&h, &access).await;
        let enrolled = h.engine.begin_totp_enrollment(access.id).await.unwrap();
        let secret = totp_rs::Secret::Encoded(enrolled.secret_base32)
            .to_bytes()
            .unwrap();
        let totp = totp_rs::TOTP::new_unchecked(
            totp_rs::Algorithm::SHA1,
            6,
            1,
            30,
            secret,
            None,
            "t".into(),
        );
        let now = chrono::Utc::now().timestamp() as u64;
        h.engine
            .confirm_totp(access.id, &totp.generate(now))
            .await
            .unwrap();

        let mut browser = Browser::default();
        let flow = body_json(browser.call(&h, "GET", "/v1/login", None, json!({})).await).await;
        let path = format!("/v1/flows/{}", flow["flow_id"].as_str().unwrap());
        let csrf = &flow["csrf_token"];
        for (step, body) in [
            (
                "identify",
                json!({"identifier": access.name.as_str(), "csrf_token": csrf}),
            ),
            (
                "password",
                json!({"password": PASSWORD, "csrf_token": csrf}),
            ),
        ] {
            let response = browser
                .call(&h, "POST", &format!("{path}/{step}"), None, body)
                .await;
            assert_eq!(response.status(), StatusCode::OK);
        }
        let directory = Some(h.engine.list_directories().await.unwrap()[0].id);
        let direct = h
            .engine
            .authenticate_password_direct(Provider, directory, &access.name, &password(PASSWORD))
            .await;
        let Err(AuthError::TotpRequired(pending)) = direct else {
            panic!("expected a pending login");
        };

        if recover {
            let body = json!({"passphrase": phrase, "new_password": NEW_PASSWORD});
            let name = access.name.as_str();
            let response = Browser::default()
                .login(&h, "/v1/login", name, "recover", body)
                .await;
            assert_eq!(response.status(), StatusCode::OK);
        } else {
            let session = &access.sessions[0].session;
            h.engine
                .change_password(session, None, &password(NEW_PASSWORD))
                .await
                .unwrap();
        }

        // The same unused code, so only the new password can be the reason.
        let code = totp.generate(now + 30);
        let direct = h
            .engine
            .authenticate_totp_direct(Provider, &pending.token, &code)
            .await;
        assert!(matches!(direct, Err(AuthError::InvalidCredentials)));
        let body = json!({"code": code, "csrf_token": csrf});
        let response = browser
            .call(&h, "POST", &format!("{path}/totp"), None, body)
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(browser.sessions().is_empty());

        // The code itself is good.
        let direct = h
            .engine
            .authenticate_password_direct(
                Provider,
                directory,
                &access.name,
                &password(NEW_PASSWORD),
            )
            .await;
        let Err(AuthError::TotpRequired(pending)) = direct else {
            panic!("expected a pending login");
        };
        h.engine
            .authenticate_totp_direct(Provider, &pending.token, &code)
            .await
            .unwrap();
    }
}

/// Issuance of every kind racing a password change: nobody fails with an
/// internal error (a deadlock would be one), and nothing issued on the
/// strength of the old state works afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn nothing_issued_during_a_password_change_survives_it() {
    let h = Arc::new(harness().await);
    for round in 0..4 {
        let access = Arc::new(Access::new(&h).await);
        let directory = Some(h.engine.list_directories().await.unwrap()[0].id);
        let (_, proof) = h
            .engine
            .verify_login_password_in_directory(directory, &access.name, &password(PASSWORD))
            .await
            .unwrap();
        let flow = h.engine.create_login_flow(None).await.unwrap();
        h.engine
            .identify_login_flow(&flow.id, &flow.csrf_token, access.name.as_str(), directory)
            .await
            .unwrap();

        let change = tokio::spawn({
            let (h, access) = (h.clone(), access.clone());
            async move {
                let session = &access.sessions[0].session;
                h.engine
                    .change_password(session, None, &password(NEW_PASSWORD))
                    .await
            }
        });
        // Hashing the new password comes first and takes most of the change.
        // The loops below run until the change stops them.
        let delay = Duration::from_millis(round * 150);
        let rotate = tokio::spawn({
            let (h, access) = (h.clone(), access.clone());
            async move {
                let mut token = reread(&access.refresh);
                loop {
                    match h
                        .engine
                        .rotate_refresh_token(&token, &access.client, HOUR, None, None)
                        .await
                    {
                        Ok(rotated) => token = rotated.token,
                        Err(AuthError::InvalidToken) => return token,
                        Err(error) => panic!("rotation: {error}"),
                    }
                }
            }
        });
        let exchange = tokio::spawn({
            let (h, access) = (h.clone(), access.clone());
            async move {
                let session = &access.sessions[1];
                let grant = grant(&h, &access.client, &session.session);
                let binding = AuthorizationSession::Legacy(session.token.clone());
                let mut issued = Vec::new();
                loop {
                    let result = async {
                        let code = h
                            .engine
                            .mint_authorization_code(&grant, &binding, None)
                            .await?;
                        h.engine
                            .consume_authorization_code(&code, &access.client)
                            .await?;
                        h.engine
                            .issue_refresh_token(&refresh_grant(&grant), HOUR)
                            .await
                    };
                    match result.await {
                        Ok(token) => issued.push(token),
                        Err(AuthError::InvalidToken) => return issued,
                        Err(error) => panic!("exchange: {error}"),
                    }
                }
            }
        });
        let login = tokio::spawn({
            let h = h.clone();
            async move {
                tokio::time::sleep(delay).await;
                h.engine
                    .finish_login_flow(
                        &flow.id,
                        &flow.csrf_token,
                        None,
                        None,
                        false,
                        VerifiedLogin::Password(proof),
                        "authenticate",
                        None,
                    )
                    .await
            }
        });
        change.await.unwrap().unwrap();
        let mut tokens = exchange.await.unwrap();
        tokens.push(rotate.await.unwrap());
        for token in tokens {
            assert!(matches!(
                h.engine
                    .rotate_refresh_token(&token, &access.client, HOUR, None, None)
                    .await,
                Err(AuthError::InvalidToken)
            ));
        }
        match login.await.unwrap() {
            Ok(login) => assert!(h.engine.verify_session(&login.issued.token).await.is_err()),
            Err(error) => assert!(
                matches!(error, AuthError::InvalidCredentials),
                "login: {error}"
            ),
        }
        access.assert_ended(&h).await;
    }
}

/// The same with a rotation held open after it has written the successor.
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a PostgreSQL DATABASE_URL that can create databases"]
async fn a_password_change_waits_for_a_rotation_in_progress() {
    use diesel::connection::SimpleConnection;
    let db = test_db::TestDb::new();
    let h = Arc::new(harness_at(db.url(), false, |s| s).await);
    let access = Access::new(&h).await;
    test_db::connect(&db.url())
        .batch_execute(
            "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS
                 $$ BEGIN PERFORM pg_sleep(2); RETURN NEW; END $$;
             CREATE TRIGGER slow AFTER INSERT ON pyratite.oauth_refresh_token
                 FOR EACH ROW EXECUTE FUNCTION slow()",
        )
        .unwrap();
    let rotation = tokio::spawn({
        let (h, token, client) = (h.clone(), reread(&access.refresh), access.client.clone());
        async move {
            h.engine
                .rotate_refresh_token(&token, &client, HOUR, None, None)
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(700)).await;
    h.engine
        .change_password(&access.sessions[0].session, None, &password(NEW_PASSWORD))
        .await
        .unwrap();
    let successor = rotation.await.unwrap().unwrap().token;
    assert!(matches!(
        h.engine
            .rotate_refresh_token(&successor, &access.client, HOUR, None, None)
            .await,
        Err(AuthError::InvalidToken)
    ));
    access.assert_ended(&h).await;
}
