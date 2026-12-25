//! Ending OAuth access: what each way of doing it does to authorization
//! codes, consent requests and refresh tokens.
mod oauth_support;

use std::time::Duration;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use oauth_support::*;
use pyratite_engine::{
    AuthError, AuthorizationCode, IdentityId, IdentityState, SessionToken,
    db::ToDb,
    oauth::{AuthorizationGrant, AuthorizationSession, RefreshGrant},
    schema::oauth_refresh_token,
};
use serde_json::{Value, json};
use tower::ServiceExt;

const HOUR: Duration = Duration::from_secs(3600);

/// Everything that ends an app's access while leaving the app registered.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    Disconnect,
    RevokeAll,
    Disable,
    DisableAndEnable,
}

const ENDS: [End; 4] = [
    End::Disconnect,
    End::RevokeAll,
    End::Disable,
    End::DisableAndEnable,
];

/// One signed-in user and one app.
struct User {
    h: Harness,
    id: IdentityId,
    session: String,
    client: String,
}

impl User {
    async fn new(first_party: bool) -> Self {
        Self::on(harness().await, first_party).await
    }

    async fn on(h: Harness, first_party: bool) -> Self {
        let session = h.sign_in().await;
        let id = h.identity_id().await;
        let client = h.client(first_party).await;
        Self {
            h,
            id,
            session,
            client,
        }
    }

    /// The consent request behind the screen, or the code if there is none.
    async fn authorize(&self, pkce: &Pkce) -> Result<String, String> {
        let h = &self.h;
        let uri = h.authorize_uri(&self.client, pkce, Some(&h.resource_uri), Some("mcp:read"));
        let target = location(&h.get(&uri, Some(&self.session)).await);
        match query_param(&target, "consent_flow") {
            Some(flow) => Err(flow),
            None => Ok(query_param(&target, "code").expect("a code")),
        }
    }

    async fn code(&self, pkce: &Pkce) -> String {
        let flow = match self.authorize(pkce).await {
            Ok(code) => return code,
            Err(flow) => format!("/v1/oauth/consent/{flow}"),
        };
        let screen = body_json(self.h.get(&flow, Some(&self.session)).await).await;
        let approve = json!({"approve": true, "csrf_token": screen["csrf_token"]});
        let response = self.h.post_json(&flow, approve, Some(&self.session)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let target = body_json(response).await["redirect_to"].clone();
        query_param(target.as_str().unwrap(), "code").unwrap()
    }

    async fn exchange(&self, code: &str, pkce: &Pkce) -> (StatusCode, Value) {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", CLIENT_REDIRECT),
            ("client_id", &self.client),
            ("code_verifier", &pkce.verifier),
        ];
        let response = self.h.post_form("/oauth2/token", &form).await;
        (response.status(), body_json(response).await)
    }

    async fn refresh(&self, token: &Value) -> (StatusCode, Value) {
        let form = [
            ("grant_type", "refresh_token"),
            ("refresh_token", token.as_str().unwrap()),
            ("client_id", &self.client),
        ];
        let response = self.h.post_form("/oauth2/token", &form).await;
        (response.status(), body_json(response).await)
    }

    async fn end(&self, end: End) {
        let h = &self.h;
        match end {
            End::Disconnect => {
                let path = format!("/v1/account/connections/{}", self.client);
                let response = h.delete(&path, &self.session).await;
                assert_eq!(response.status(), StatusCode::NO_CONTENT);
            }
            End::RevokeAll => {
                let request = Request::post(format!("/v1/identities/{}/revoke-sessions", self.id))
                    .header("authorization", format!("Bearer {}", h.service_token))
                    .body(Body::empty())
                    .unwrap();
                let response = h.app.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
            }
            End::Disable | End::DisableAndEnable => {
                let set = |state| h.engine.set_identity_state(self.id, state);
                set(IdentityState::Disabled).await.unwrap();
                if end == End::DisableAndEnable {
                    set(IdentityState::Active).await.unwrap();
                }
            }
        }
    }

    async fn unrevoked_tokens(&self) -> i64 {
        oauth_refresh_token::table
            .filter(oauth_refresh_token::identity_id.eq(self.id.as_uuid().db()))
            .filter(oauth_refresh_token::revoked_at.is_null())
            .count()
            .get_result(&mut self.h.db().await)
            .await
            .unwrap()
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

#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn a_code_is_not_redeemable_once_access_has_ended() {
    for first_party in [false, true] {
        for end in ENDS {
            let user = User::new(first_party).await;
            let pkce = Pkce::generate();
            let code = user.code(&pkce).await;
            user.end(end).await;
            let (status, body) = user.exchange(&code, &pkce).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{end:?}: {body}");
            assert_eq!(body["error"], "invalid_grant", "{end:?}");
            assert_eq!(user.unrevoked_tokens().await, 0, "{end:?}");
        }
    }
}

/// The token endpoint redeems a code and issues the tokens in two
/// transactions; access can end between them, and be granted again.
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn a_redeemed_code_yields_no_token_once_access_has_ended() {
    for first_party in [false, true] {
        for end in ENDS {
            let user = User::new(first_party).await;
            let engine = &user.h.engine;
            let code = AuthorizationCode::from_raw(&user.code(&Pkce::generate()).await).unwrap();
            let grant = engine
                .consume_authorization_code(&code, &user.client)
                .await
                .unwrap();
            user.end(end).await;
            if end == End::Disconnect {
                user.code(&Pkce::generate()).await;
            }
            let result = engine
                .issue_refresh_token_for_code(&code, &refresh_grant(&grant), HOUR)
                .await;
            assert!(
                matches!(result, Err(AuthError::InvalidToken)),
                "{end:?}: {result:?}"
            );
            assert_eq!(user.unrevoked_tokens().await, 0, "{end:?}");
        }
    }
}

/// Without a code to look up, the state of the grant itself still decides.
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn a_first_refresh_token_needs_a_standing_authorization() {
    for (first_party, end, issued) in [
        (false, None, true),
        (true, None, true),
        (false, Some(End::Disconnect), false),
        (true, Some(End::RevokeAll), false),
        (true, Some(End::Disable), false),
    ] {
        let user = User::new(first_party).await;
        let engine = &user.h.engine;
        let code = AuthorizationCode::from_raw(&user.code(&Pkce::generate()).await).unwrap();
        let grant = engine
            .consume_authorization_code(&code, &user.client)
            .await
            .unwrap();
        if let Some(end) = end {
            user.end(end).await;
        }
        let result = engine
            .issue_refresh_token(&refresh_grant(&grant), HOUR)
            .await;
        match result {
            Ok(_) => assert!(issued, "{end:?}"),
            Err(AuthError::InvalidToken) => assert!(!issued, "{first_party} {end:?}"),
            Err(error) => panic!("{end:?}: {error}"),
        }
    }
}

#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn a_disconnected_app_can_be_connected_again() {
    let user = User::new(false).await;
    // An open consent screen is all there is to end yet.
    let open = user.authorize(&Pkce::generate()).await.unwrap_err();
    user.end(End::Disconnect).await;
    let path = format!("/v1/oauth/consent/{open}");
    let response = user.h.get(&path, Some(&user.session)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let pkce = Pkce::generate();
    let code = user.code(&pkce).await;
    let (status, old) = user.exchange(&code, &pkce).await;
    assert_eq!(status, StatusCode::OK, "{old}");
    user.end(End::Disconnect).await;
    // The approval is gone, so there is a screen again.
    user.authorize(&Pkce::generate()).await.unwrap_err();

    let pkce = Pkce::generate();
    let code = user.code(&pkce).await;
    let (status, new) = user.exchange(&code, &pkce).await;
    assert_eq!(status, StatusCode::OK, "{new}");
    assert_eq!(
        user.refresh(&old["refresh_token"]).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(user.refresh(&new["refresh_token"]).await.0, StatusCode::OK);

    user.end(End::Disconnect).await;
    let nothing = user
        .h
        .delete(
            &format!("/v1/account/connections/{}", user.client),
            &user.session,
        )
        .await;
    assert_eq!(nothing.status(), StatusCode::NOT_FOUND);
}

/// Ending all access keeps the approvals: the app has to send the user
/// through sign-in again, but not through the consent screen.
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn ending_all_access_keeps_saved_approvals() {
    let user = User::new(false).await;
    let pkce = Pkce::generate();
    let code = user.code(&pkce).await;
    let (_, tokens) = user.exchange(&code, &pkce).await;
    user.end(End::RevokeAll).await;
    assert_eq!(
        user.refresh(&tokens["refresh_token"]).await.0,
        StatusCode::BAD_REQUEST
    );
    let kept = user
        .h
        .engine
        .find_consent(&user.client, user.id, user.h.registration_id)
        .await
        .unwrap();
    assert!(kept.is_some());

    let unknown = IdentityId::from_uuid(uuid::Uuid::now_v7());
    assert_eq!(user.h.engine.revoke_all_sessions(unknown).await.unwrap(), 0);
}

/// Signing out of one session stops the codes issued from it, not the apps
/// connected earlier.
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn an_ordinary_logout_keeps_connected_apps() {
    let user = User::new(false).await;
    let pkce = Pkce::generate();
    let code = user.code(&pkce).await;
    let (_, tokens) = user.exchange(&code, &pkce).await;
    let pkce = Pkce::generate();
    let code = user.code(&pkce).await;
    let session = SessionToken::from_raw(&user.session).unwrap();
    user.h.engine.revoke_session(&session).await.unwrap();
    assert_eq!(user.exchange(&code, &pkce).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        user.refresh(&tokens["refresh_token"]).await.0,
        StatusCode::OK
    );
}

/// Two approvals of the same app in a row: the second replaces the scopes on
/// record, and the first code still stands for what was approved with it.
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn a_code_outlives_a_later_approval_of_other_scopes() {
    let user = User::new(false).await;
    let pkce = Pkce::generate();
    let code = user.code(&pkce).await;
    let h = &user.h;
    let uri = h.authorize_uri(
        &user.client,
        &Pkce::generate(),
        Some(&h.resource_uri),
        Some("mcp:write"),
    );
    let target = location(&h.get(&uri, Some(&user.session)).await);
    let flow = query_param(&target, "consent_flow").unwrap();
    let flow = h.engine.get_consent_flow(&flow).await.unwrap();
    let binding = AuthorizationSession::Legacy(SessionToken::from_raw(&user.session).unwrap());
    let second = AuthorizationGrant {
        client_id: flow.client_id.clone(),
        identity_id: flow.identity_id,
        session_id: flow.session_id,
        registration_id: flow.registration_id,
        resource_uri: flow.resource_uri.clone(),
        redirect_uri: flow.redirect_uri.clone(),
        scopes: flow.scopes.clone(),
        code_challenge: flow.code_challenge.clone(),
        code_challenge_method: flow.code_challenge_method.clone(),
        nonce: None,
    };
    h.engine
        .mint_authorization_code(&second, &binding, Some(&flow.id))
        .await
        .unwrap();
    let (status, body) = user.exchange(&code, &pkce).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scope"], "mcp:read");
}

/// What the holder of an access token gets back from the server.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Endpoint {
    UserInfo,
    Introspection,
}

impl User {
    /// Signs in with the app for one endpoint's audience; returns the token
    /// response.
    async fn tokens(&self, endpoint: Endpoint) -> Value {
        let h = &self.h;
        let pkce = Pkce::generate();
        let code = match endpoint {
            Endpoint::Introspection => self.code(&pkce).await,
            Endpoint::UserInfo => {
                let uri = h.authorize_uri(&self.client, &pkce, None, Some("openid"));
                let target = location(&h.get(&uri, Some(&self.session)).await);
                query_param(&target, "code").expect("a first-party client")
            }
        };
        let (status, body) = self.exchange(&code, &pkce).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn accepted(&self, endpoint: Endpoint, access_token: &str) -> bool {
        let h = &self.h;
        match endpoint {
            Endpoint::UserInfo => {
                let response = h.bearer_get("/oauth2/userinfo", access_token).await;
                let status = response.status();
                let body = body_json(response).await;
                if status != StatusCode::OK {
                    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
                    assert_eq!(body["error"], "invalid_token");
                }
                status == StatusCode::OK
            }
            Endpoint::Introspection => {
                let response = h.introspect(access_token, &h.service_token).await;
                assert_eq!(response.status(), StatusCode::OK);
                let body = body_json(response).await;
                let active = body["active"].as_bool().unwrap();
                if !active {
                    assert_eq!(body, json!({"active": false}));
                }
                active
            }
        }
    }

    async fn revoke_token(&self, token: &Value) {
        let form = [
            ("token", token.as_str().unwrap()),
            ("client_id", &self.client),
        ];
        let response = self.h.post_form("/oauth2/revoke", &form).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
}

fn access(tokens: &Value) -> &str {
    tokens["access_token"].as_str().unwrap()
}

fn claims(tokens: &Value) -> Value {
    use base64::Engine as _;
    let payload = access(tokens).split('.').nth(1).unwrap();
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    serde_json::from_slice(&payload).unwrap()
}

/// The same access token as an earlier version would have issued it.
async fn without_grant_id(user: &User, tokens: &Value) -> String {
    let mut claims = claims(tokens);
    assert!(claims.as_object_mut().unwrap().remove("grant_id").is_some());
    forge_jwt(&user.h.engine, Some("at+jwt"), claims).await
}

#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn an_access_token_is_refused_once_access_has_ended() {
    for endpoint in [Endpoint::UserInfo, Endpoint::Introspection] {
        for end in [End::Disconnect, End::RevokeAll, End::Disable] {
            let user = User::new(true).await;
            let tokens = user.tokens(endpoint).await;
            let older = without_grant_id(&user, &tokens).await;
            for token in [access(&tokens), &older] {
                assert!(user.accepted(endpoint, token).await);
            }
            user.end(end).await;
            for token in [access(&tokens), &older] {
                assert!(
                    !user.accepted(endpoint, token).await,
                    "{endpoint:?} {end:?}"
                );
            }
        }

        let user = User::new(true).await;
        let tokens = user.tokens(endpoint).await;
        user.h
            .engine
            .revoke_oauth_client(&user.client)
            .await
            .unwrap();
        assert!(!user.accepted(endpoint, access(&tokens)).await);
    }
}

#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn an_access_token_outlives_a_refresh_and_an_ordinary_logout() {
    for endpoint in [Endpoint::UserInfo, Endpoint::Introspection] {
        let user = User::new(true).await;
        let first = user.tokens(endpoint).await;
        let (_, second) = user.refresh(&first["refresh_token"]).await;
        assert_eq!(claims(&first)["grant_id"], claims(&second)["grant_id"]);
        let session = SessionToken::from_raw(&user.session).unwrap();
        user.h.engine.revoke_session(&session).await.unwrap();
        for tokens in [&first, &second] {
            assert!(user.accepted(endpoint, access(tokens)).await);
        }
        // Both belong to the grant that a replay ends.
        user.refresh(&first["refresh_token"]).await;
        for tokens in [&first, &second] {
            assert!(!user.accepted(endpoint, access(tokens)).await);
        }
    }
}

/// Two authorizations of one app by one user are two grants.
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn an_access_token_depends_on_its_own_grant_only() {
    for endpoint in [Endpoint::UserInfo, Endpoint::Introspection] {
        let user = User::new(true).await;
        let ended = user.tokens(endpoint).await;
        let kept = user.tokens(endpoint).await;
        assert_ne!(claims(&ended)["grant_id"], claims(&kept)["grant_id"]);
        user.revoke_token(&ended["refresh_token"]).await;
        assert!(!user.accepted(endpoint, access(&ended)).await);
        assert!(user.accepted(endpoint, access(&kept)).await);

        // A new authorization does not bring back what a disconnect ended.
        user.end(End::Disconnect).await;
        let new = user.tokens(endpoint).await;
        assert!(!user.accepted(endpoint, access(&kept)).await);
        assert!(user.accepted(endpoint, access(&new)).await);
    }
}

/// Without the claim the grant is known only by its session, client, user and
/// audience, and the token is refused once every such grant is revoked.
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn an_access_token_without_a_grant_id_is_refused_when_no_match_is_left() {
    let endpoint = Endpoint::Introspection;
    let user = User::new(true).await;
    let first = user.tokens(endpoint).await;
    let second = user.tokens(endpoint).await;
    let older = without_grant_id(&user, &first).await;
    user.revoke_token(&first["refresh_token"]).await;
    assert!(user.accepted(endpoint, &older).await);

    // A grant from another session cannot be the one.
    let engine = &user.h.engine;
    let elsewhere = engine
        .mint_session(user.id, pyratite_engine::AuthMethod::Password)
        .await
        .unwrap();
    let other = User {
        session: elsewhere.token.expose_secret().to_string(),
        ..user
    };
    let third = other.tokens(endpoint).await;
    other.revoke_token(&second["refresh_token"]).await;
    assert!(!other.accepted(endpoint, &older).await);
    assert!(other.accepted(endpoint, access(&third)).await);
}

#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn introspection_does_not_report_the_grant_id() {
    let user = User::new(true).await;
    let tokens = user.tokens(Endpoint::Introspection).await;
    let response = user
        .h
        .introspect(access(&tokens), &user.h.service_token)
        .await;
    let body = body_json(response).await;
    assert_eq!(body["active"], true);
    assert!(body.get("grant_id").is_none());
}

// Run the database-wide sweep only in an isolated test database.
#[tokio::test]
#[cfg_attr(
    feature = "postgres",
    ignore = "requires a live Postgres via DATABASE_URL"
)]
async fn maintenance_keeps_grants_until_both_access_and_replay_windows_end() {
    let db = test_db::TestDb::new();
    let day = HOUR * 24;
    let mut h = harness_at(db.url().into(), false, |mut settings| {
        settings.access_ttl = day * 10;
        settings.refresh_ttl = day;
        settings
    })
    .await;
    h.temp_db = Some(db);
    let user = User::on(h, true).await;
    let tokens = user.tokens(Endpoint::Introspection).await;
    let engine = &user.h.engine;

    // Age the grant independently of the JWT so we can still introspect it.
    for (age, access_days, remaining) in [(9, 10, 1), (7, 1, 1), (11, 10, 0)] {
        let issued = chrono::Utc::now() - chrono::Duration::days(age);
        diesel::update(oauth_refresh_token::table)
            .set((
                oauth_refresh_token::issued_at.eq(issued),
                oauth_refresh_token::expires_at.eq(issued + chrono::Duration::days(1)),
            ))
            .execute(&mut user.h.db().await)
            .await
            .unwrap();
        engine
            .run_oauth_maintenance(day * 90, day * access_days, day * 30)
            .await
            .unwrap();
        assert_eq!(user.unrevoked_tokens().await, remaining);
        assert_eq!(
            user.accepted(Endpoint::Introspection, access(&tokens)).await,
            remaining == 1
        );
    }
}

/// Revocation overlapping issuance on PostgreSQL. SQLite runs one writing
/// transaction at a time.
#[cfg(feature = "postgres")]
mod concurrent {
    use std::sync::Arc;

    use diesel::connection::SimpleConnection;
    use pyratite_engine::{AuthMethod, RefreshToken, Session, Username, oauth::ConsentFlowRequest};
    use uuid::Uuid;

    use super::*;

    /// Holds every insert of a refresh token open, after the row is written
    /// and before its transaction commits, until released.
    struct Gate(test_db::AsyncConn);

    impl Gate {
        async fn close(db: &test_db::TestDb) -> Self {
            db.conn()
                .batch_execute(
                    "CREATE FUNCTION gate() RETURNS trigger LANGUAGE plpgsql AS
                         $$ BEGIN PERFORM pg_advisory_xact_lock_shared(1); RETURN NEW; END $$;
                     CREATE TRIGGER gate AFTER INSERT ON pyratite.oauth_refresh_token
                         FOR EACH ROW EXECUTE FUNCTION gate()",
                )
                .unwrap();
            let mut conn = db.async_conn().await;
            diesel::sql_query("SELECT pg_advisory_lock(1)")
                .execute(&mut conn)
                .await
                .unwrap();
            Self(conn)
        }

        /// Waits until `expected` transactions wait for a lock, or `done`.
        async fn waiting(&mut self, expected: i64, done: impl Fn() -> bool) {
            #[derive(QueryableByName)]
            struct Count {
                #[diesel(sql_type = diesel::sql_types::BigInt)]
                n: i64,
            }
            for _ in 0..1000 {
                let waiting: Count = diesel::sql_query(
                    "SELECT count(*) AS n FROM pg_stat_activity
                      WHERE datname = current_database() AND wait_event_type = 'Lock'",
                )
                .get_result(&mut self.0)
                .await
                .unwrap();
                if waiting.n >= expected || done() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("no {expected} transactions waiting for a lock");
        }

        async fn open(mut self) {
            diesel::sql_query("SELECT pg_advisory_unlock(1)")
                .execute(&mut self.0)
                .await
                .unwrap();
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Revocation {
        Access(End),
        /// RFC 7009, with the token being refreshed.
        Token,
        /// An older token of the same grant is presented again.
        Reuse,
        /// The token being refreshed is presented by a second request.
        DoubleUse,
    }

    impl User {
        async fn revoke(&self, revocation: Revocation, older: &Value, current: &Value) {
            match revocation {
                Revocation::Access(end) => self.end(end).await,
                Revocation::Token => {
                    let form = [
                        ("token", current.as_str().unwrap()),
                        ("client_id", &self.client),
                    ];
                    let response = self.h.post_form("/oauth2/revoke", &form).await;
                    assert_eq!(response.status(), StatusCode::OK);
                }
                Revocation::Reuse => {
                    assert_eq!(self.refresh(older).await.0, StatusCode::BAD_REQUEST)
                }
                Revocation::DoubleUse => {
                    assert_eq!(self.refresh(current).await.0, StatusCode::BAD_REQUEST)
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires a PostgreSQL DATABASE_URL that can create databases"]
    async fn a_revocation_covers_a_refresh_in_progress() {
        for revocation in [
            Revocation::Access(End::Disconnect),
            Revocation::Access(End::RevokeAll),
            Revocation::Access(End::Disable),
            Revocation::Token,
            Revocation::Reuse,
            Revocation::DoubleUse,
        ] {
            let db = test_db::TestDb::new();
            let user = Arc::new(User::on(harness_at(db.url(), false, |s| s).await, false).await);
            let pkce = Pkce::generate();
            let code = user.code(&pkce).await;
            let older = user.exchange(&code, &pkce).await.1["refresh_token"].clone();
            let current = user.refresh(&older).await.1["refresh_token"].clone();

            let mut gate = Gate::close(&db).await;
            let refresh = tokio::spawn({
                let (user, current) = (user.clone(), current.clone());
                async move { user.refresh(&current).await }
            });
            gate.waiting(1, || false).await;
            let revoke = tokio::spawn({
                let user = user.clone();
                async move { user.revoke(revocation, &older, &current).await }
            });
            gate.waiting(2, || revoke.is_finished()).await;
            gate.open().await;
            let (status, body) = refresh.await.unwrap();
            revoke.await.unwrap();

            // The refresh came first, unless its answer was built too late.
            let disabled = revocation == Revocation::Access(End::Disable);
            if status == StatusCode::OK {
                let (status, body) = user.refresh(&body["refresh_token"]).await;
                assert_ne!(status, StatusCode::OK, "{revocation:?}: {body}");
            } else {
                assert!(disabled, "{revocation:?}: {body}");
            }
            assert_eq!(user.unrevoked_tokens().await, 0, "{revocation:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires a PostgreSQL DATABASE_URL that can create databases"]
    async fn a_revocation_covers_a_code_exchange_in_progress() {
        for revocation in [
            Revocation::Access(End::Disconnect),
            Revocation::Access(End::RevokeAll),
        ] {
            for first_party in [false, true] {
                let db = test_db::TestDb::new();
                let h = harness_at(db.url(), false, |s| s).await;
                let user = Arc::new(User::on(h, first_party).await);
                let pkce = Pkce::generate();
                let code = user.code(&pkce).await;
                let mut gate = Gate::close(&db).await;
                let exchange = tokio::spawn({
                    let user = user.clone();
                    async move { user.exchange(&code, &pkce).await }
                });
                gate.waiting(1, || false).await;
                let revoke = tokio::spawn({
                    let user = user.clone();
                    async move { user.revoke(revocation, &Value::Null, &Value::Null).await }
                });
                gate.waiting(2, || revoke.is_finished()).await;
                gate.open().await;
                let (status, body) = exchange.await.unwrap();
                assert_eq!(status, StatusCode::OK, "{revocation:?}: {body}");
                revoke.await.unwrap();
                let (status, body) = user.refresh(&body["refresh_token"]).await;
                assert_ne!(status, StatusCode::OK, "{revocation:?}: {body}");
                assert_eq!(user.unrevoked_tokens().await, 0, "{revocation:?}");
            }
        }
    }

    const SCOPES: [&str; 2] = ["mcp:read", "mcp:write"];

    /// Several identities using several apps at two resources.
    struct Crowd {
        h: Harness,
        identities: Vec<IdentityId>,
        clients: Vec<String>,
        resources: Vec<(Uuid, String)>,
    }

    /// Everything here races, so work may be refused; it must not fail.
    fn refused<T>(what: &str, result: Result<T, AuthError>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(
                AuthError::InvalidToken
                | AuthError::NotFound
                | AuthError::Forbidden
                | AuthError::ScopeNotGranted
                | AuthError::ConsentRequired
                | AuthError::SessionExpired
                | AuthError::IdentityDisabled,
            ) => None,
            Err(error) => panic!("{what}: {error:?}"),
        }
    }

    impl Crowd {
        async fn new(db: &test_db::TestDb) -> Self {
            let h = harness_at(db.url(), false, |s| s).await;
            let directory = h.engine.list_directories().await.unwrap()[0].id;
            let mut identities = Vec::new();
            for _ in 0..3 {
                let name = Username::new(&Uuid::new_v4().simple().to_string()).unwrap();
                let identity = h.engine.create_identity(directory, &name, "Test").await;
                identities.push(identity.unwrap().id);
            }
            let mut clients = Vec::new();
            for first_party in [false, false, true] {
                clients.push(h.client(first_party).await);
            }
            let service = h.engine.list_services().await.unwrap()[0].id;
            let second = h
                .engine
                .create_oauth_resource(
                    "https://rs.oauth.test/second",
                    service,
                    SCOPES.map(String::from).to_vec(),
                    json!({}),
                )
                .await
                .unwrap();
            let resources = vec![
                (h.registration_id, h.resource_uri.clone()),
                (second.registration_id, second.resource_uri),
            ];
            Self {
                h,
                identities,
                clients,
                resources,
            }
        }

        /// Approves an app and redeems the code, leaving a second code and a
        /// second consent request behind.
        async fn connect(&self, id: IdentityId, client: &str, at: usize) -> Option<RefreshToken> {
            let engine = &self.h.engine;
            let issued = engine.mint_session(id, AuthMethod::Password).await;
            let issued = refused("session", issued)?;
            let session: &Session = &issued.session;
            let (registration_id, resource_uri) = self.resources[at].clone();
            let request = || ConsentFlowRequest {
                client_id: client.into(),
                identity_id: id,
                session_id: *session.id.as_uuid(),
                account_id: None,
                registration_id,
                resource_uri: resource_uri.clone(),
                scopes: vec![SCOPES[0].into()],
                redirect_uri: CLIENT_REDIRECT.into(),
                state: None,
                nonce: None,
                code_challenge: "challenge".into(),
                code_challenge_method: "S256".into(),
                cimd: None,
            };
            let flow = refused("flow", engine.create_consent_flow(request()).await)?;
            refused("flow", engine.create_consent_flow(request()).await)?;
            let grant = AuthorizationGrant {
                client_id: client.into(),
                identity_id: id,
                session_id: *session.id.as_uuid(),
                registration_id,
                resource_uri: resource_uri.clone(),
                redirect_uri: CLIENT_REDIRECT.into(),
                scopes: vec![SCOPES[0].into()],
                code_challenge: "challenge".into(),
                code_challenge_method: "S256".into(),
                nonce: None,
            };
            let binding = AuthorizationSession::Legacy(issued.token.clone());
            let code = engine
                .mint_authorization_code(&grant, &binding, Some(&flow.id))
                .await;
            let code = refused("mint", code)?;
            let spare = engine.mint_authorization_code(&grant, &binding, None).await;
            refused("mint", spare)?;
            let redeemed = engine.consume_authorization_code(&code, client).await;
            let grant = refused("consume", redeemed)?;
            let token = engine
                .issue_refresh_token_for_code(&code, &refresh_grant(&grant), HOUR)
                .await;
            refused("issue", token)
        }

        async fn rotate(&self, token: &RefreshToken, client: &str) -> Option<RefreshToken> {
            let rotated = self
                .h
                .engine
                .rotate_refresh_token(token, client, HOUR, None, None)
                .await;
            Some(refused("rotate", rotated)?.token)
        }

        /// One use of an app from connecting to the end of the grant.
        async fn use_app(&self, turn: usize) {
            let id = self.identities[turn % self.identities.len()];
            let client = &self.clients[turn / 2 % self.clients.len()];
            let Some(first) = self.connect(id, client, turn % 2).await else {
                return;
            };
            let Some(second) = self.rotate(&first, client).await else {
                return;
            };
            match turn % 4 {
                0 => {
                    let result = self.h.engine.revoke_refresh_token(&second, client).await;
                    refused("RFC 7009", result);
                }
                1 => {
                    // Two replays and a rotation of the same grant at once.
                    let Some(third) = self.rotate(&second, client).await else {
                        return;
                    };
                    tokio::join!(
                        self.rotate(&first, client),
                        self.rotate(&second, client),
                        self.rotate(&third, client),
                    );
                }
                _ => {
                    // The same token twice at once.
                    tokio::join!(self.rotate(&second, client), self.rotate(&second, client));
                }
            }
        }

        /// One revocation that spans grants.
        async fn end_some(&self, worker: usize, turn: usize) {
            let engine = &self.h.engine;
            let id = self.identities[turn % self.identities.len()];
            let client = &self.clients[turn / 3 % self.clients.len()];
            match worker {
                0 => {
                    refused("disconnect", engine.revoke_connection(id, client).await);
                }
                1 => {
                    refused("revoke all", engine.revoke_all_sessions(id).await);
                }
                _ => {
                    for state in [IdentityState::Disabled, IdentityState::Active] {
                        refused("state", engine.set_identity_state(id, state).await);
                    }
                }
            }
        }
    }

    /// PostgreSQL ends one side of a deadlock with an error, which nothing
    /// here tolerates.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    #[ignore = "requires a PostgreSQL DATABASE_URL that can create databases"]
    async fn revocations_and_refreshes_run_together_without_deadlocks() {
        let db = test_db::TestDb::new();
        let crowd = Arc::new(Crowd::new(&db).await);
        let mut tasks = Vec::new();
        for user in 0..6 {
            let crowd = crowd.clone();
            tasks.push(tokio::spawn(async move {
                for turn in 0..40 {
                    crowd.use_app(user + turn).await;
                }
            }));
        }
        for worker in 0..3 {
            let crowd = crowd.clone();
            tasks.push(tokio::spawn(async move {
                for turn in 0..40 {
                    crowd.end_some(worker, turn).await;
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        // One last round, after which nothing may be left.
        for id in &crowd.identities {
            crowd.h.engine.revoke_all_sessions(*id).await.unwrap();
        }
        let left: i64 = oauth_refresh_token::table
            .filter(oauth_refresh_token::revoked_at.is_null())
            .count()
            .get_result(&mut crowd.h.db().await)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }
}
