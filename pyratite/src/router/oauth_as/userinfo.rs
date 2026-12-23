//! `GET|POST /oauth2/userinfo` — the OIDC claims endpoint.
//!
//! Reads only what the identity already publishes to any service holding
//! `identity_read`. Nothing here is derived from the OAuth grant beyond
//! "which identity": a token minted for userinfo's own audience with the
//! `openid` scope gets in while that grant stands, and the claims are the same
//! for every such token, except the address, which needs the `email` scope.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use pyratite_engine::IdentityId;

use super::AsState;
use super::error::{OauthError, OauthErrorCode};
use super::jwt;

pub(crate) async fn userinfo(State(state): State<Arc<AsState>>, headers: HeaderMap) -> Response {
    match run(&state, &headers).await {
        Ok(response) => response,
        Err(e) => e.into_response(),
    }
}

async fn run(state: &AsState, headers: &HeaderMap) -> Result<Response, OauthError> {
    if !state.config.enable_oidc {
        return Err(OauthError::new(
            OauthErrorCode::InvalidRequest,
            "OIDC is not enabled on this deployment",
        ));
    }

    let token = jwt::bearer_token(headers).ok_or_else(|| {
        OauthError::bearer(
            OauthErrorCode::InvalidToken,
            "a bearer access token is required",
        )
    })?;

    let keys = state
        .engine
        .public_oauth_signing_keys()
        .await
        .map_err(OauthError::from)?;
    let claims = jwt::verify_access_token(token, state.issuer(), &keys)?;

    // A token minted for a resource is that resource's to accept, even when
    // its grant also asked for `openid` (RFC 9068 §4). Userinfo has its own
    // audience, and only an `openid` sign-in is minted for it.
    if claims.aud != pyratite_engine::oauth::USERINFO_AUDIENCE {
        return Err(OauthError::bearer(
            OauthErrorCode::InvalidToken,
            "this access token was not issued for userinfo",
        ));
    }
    let granted = |scope: &str| claims.scope.split_whitespace().any(|s| s == scope);
    if !granted("openid") {
        return Err(OauthError::bearer(
            OauthErrorCode::InvalidToken,
            "this token does not carry the openid scope",
        ));
    }

    if !claims.is_live(&state.engine).await? {
        return Err(OauthError::bearer(
            OauthErrorCode::InvalidToken,
            "the access token was revoked",
        ));
    }

    let identity_id = claims
        .sub
        .parse::<uuid::Uuid>()
        .map(IdentityId::from_uuid)
        .map_err(|_| OauthError::bearer(OauthErrorCode::InvalidToken, "malformed subject"))?;

    let identity = state
        .provider
        .identity(identity_id)
        .await
        .map_err(OauthError::from)?;

    let identity_claims = state
        .engine
        .identity_claims(identity_id)
        .await
        .map_err(OauthError::from)?;
    let mut body = json!({
        "sub": claims.sub,
        "directory_id": identity_claims.directory_id,
        "directory_kind": identity_claims.directory_kind,
        "username": identity_claims.username,
        "address_id": identity_claims.address_id,
        "preferred_username": identity.username.as_str(),
        "name": identity.display_name,
        "picture": identity.avatar_url.as_ref().map(|u| u.to_string()),
    });
    if granted(pyratite_engine::oauth::EMAIL_SCOPE) {
        body["address"] = json!(identity_claims.address);
        if let Some(address) = identity_claims.address {
            body["email"] = json!(address);
        }
    }
    Ok(Json(body).into_response())
}
