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
        let h = harness().await;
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
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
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
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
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
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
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
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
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
    assert_eq!(user.refresh(&old["refresh_token"]).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(user.refresh(&new["refresh_token"]).await.0, StatusCode::OK);

    user.end(End::Disconnect).await;
    let nothing = user
        .h
        .delete(&format!("/v1/account/connections/{}", user.client), &user.session)
        .await;
    assert_eq!(nothing.status(), StatusCode::NOT_FOUND);
}

/// Ending all access keeps the approvals: the app has to send the user
/// through sign-in again, but not through the consent screen.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn ending_all_access_keeps_saved_approvals() {
    let user = User::new(false).await;
    let pkce = Pkce::generate();
    let code = user.code(&pkce).await;
    let (_, tokens) = user.exchange(&code, &pkce).await;
    user.end(End::RevokeAll).await;
    assert_eq!(user.refresh(&tokens["refresh_token"]).await.0, StatusCode::BAD_REQUEST);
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
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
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
    assert_eq!(user.refresh(&tokens["refresh_token"]).await.0, StatusCode::OK);
}

/// Two approvals of the same app in a row: the second replaces the scopes on
/// record, and the first code still stands for what was approved with it.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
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
