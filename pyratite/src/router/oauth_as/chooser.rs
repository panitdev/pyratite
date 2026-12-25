//! Browser-bound, single-use account selection for validated OAuth requests.
use super::{
    AsState,
    authorize::{AuthorizeQuery, authorize_query, resolve_authorization_session},
};
use crate::router::Client;
use crate::router::browser::{ClientOf, limit_flow_start};
use crate::router::cookie::add_flow_cookie;
use crate::router::error::ApiError;
use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::CookieJar;
use serde::Deserialize;
use std::sync::Arc;
use pyratite_engine::{AuthError, SessionToken, oauth::ChooserCredential};
use uuid::Uuid;

fn chooser_credential(headers: &HeaderMap) -> Result<Option<ChooserCredential>, AuthError> {
    if let Some(token) = crate::extract::browser_cookie(headers)? {
        return Ok(Some(ChooserCredential::Browser(token)));
    }
    CookieJar::from_headers(headers)
        .get("pyratite_session")
        .map(|c| {
            SessionToken::from_raw(c.value())
                .map(ChooserCredential::Legacy)
                .ok_or(AuthError::InvalidToken)
        })
        .transpose()
}

pub(super) async fn start_request(
    state: &AsState,
    caller: Client,
    headers: &HeaderMap,
    query: &AuthorizeQuery,
    resource: &pyratite_engine::oauth::OauthResource,
    scopes: &[String],
    force_picker: bool,
) -> Result<Response, ApiError> {
    limit_flow_start(state.rate_limiter.as_ref(), caller).await?;
    // A browser cookie that cannot be used is replaced, as in a plain sign-in.
    // Nothing else is tried in its place while the browser still sends it.
    let existing = match crate::extract::sign_in_browser_cookie(headers) {
        Some(token) if !state.engine.browser_session_is_live(&token).await? => None,
        Some(token) => Some(ChooserCredential::Browser(token)),
        None => chooser_credential(headers)?,
    };
    let mut jar = CookieJar::new();
    let token = match existing {
        Some(token) => token,
        None => {
            let browser = state.engine.create_chooser_browser().await?;
            let mut cookie = super::super::cookie::session_cookie(
                browser.token.expose_secret(),
                &state.cookie_domain,
                (browser.expires_at - chrono::Utc::now()).num_seconds(),
            );
            cookie.set_name(crate::extract::BROWSER_COOKIE);
            jar = jar.add(cookie);
            ChooserCredential::Browser(browser.token)
        }
    };
    let mut payload = serde_json::to_value(query).map_err(|e| AuthError::Internal(e.into()))?;
    payload["scope"] = scopes.join(" ").into();
    if resource.registration_source != pyratite_engine::oauth::ResourceSource::UserInfo {
        payload["resource"] = resource.resource_uri.as_str().into();
    }
    let id = state
        .engine
        .save_chooser_request(&token, resource.registration_id, payload)
        .await?;
    let ui = state.config.auth_ui_origin.trim_end_matches('/');
    let target = if force_picker
        || match &token {
            ChooserCredential::Browser(token) => !state
                .engine
                .list_browser_accounts(token)
                .await?
                .accounts
                .is_empty(),
            ChooserCredential::Legacy(_) => true,
        } {
        format!("{ui}/choose-account?request_id={id}")
    } else {
        let (url, updated) = chooser_login(state, &token, &id, jar, headers).await?;
        jar = updated;
        url
    };
    let host = super::super::cookie::clear_host_browser_cookie(
        &state.cookie_domain,
        &jar,
        crate::extract::browser_cookie_count(headers) > 0,
    );
    Ok((host, jar, Redirect::to(&target)).into_response())
}

/// Starts the sign-in for a parked request: where to send the browser, and the
/// flow's cookie.
async fn chooser_login(
    state: &AsState,
    token: &ChooserCredential,
    id: &str,
    jar: CookieJar,
    headers: &HeaderMap,
) -> Result<(String, CookieJar), ApiError> {
    let resume = state.endpoint(&format!("/v1/oauth/authorization-requests/{id}/resume"));
    let flow = state.engine.start_chooser_login(token, id, &resume).await?;
    let token = flow
        .token
        .ok_or_else(|| AuthError::Internal(anyhow::anyhow!("new flow without a token")))?;
    let url = format!(
        "{}/login?flow={}",
        state.config.auth_ui_origin.trim_end_matches('/'),
        flow.id
    );
    Ok((url, add_flow_cookie(jar, headers, &flow.id, &token, &state.cookie_domain)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Choice {
    account_id: Option<Uuid>,
    use_another_account: Option<bool>,
    use_current_account: Option<bool>,
}

pub(crate) async fn choose_account(
    State(state): State<Arc<AsState>>,
    ClientOf(caller): ClientOf,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(choice): Json<Choice>,
) -> Result<Response, ApiError> {
    let token = chooser_credential(&headers)?.ok_or(AuthError::InvalidToken)?;
    let mut jar = CookieJar::new();
    let target = match (
        choice.account_id,
        choice.use_another_account,
        choice.use_current_account,
        &token,
    ) {
        (Some(_), None, None, ChooserCredential::Browser(_))
        | (None, None, Some(true), ChooserCredential::Legacy(_)) => {
            let selected =
                resolve_authorization_session(&state, &headers, choice.account_id).await?;
            let (payload, _, registration) = state
                .engine
                .take_chooser_request(&token, &id, false)
                .await?;
            let query =
                serde_json::from_value(payload).map_err(|e| AuthError::Internal(e.into()))?;
            let response = authorize_query(
                &state,
                caller,
                query,
                &headers,
                None,
                Some(selected),
                Some(registration),
            )
            .await;
            let Some(location) = response.headers().get(axum::http::header::LOCATION) else {
                return Ok(response);
            };
            location
                .to_str()
                .map_err(|e| AuthError::Internal(e.into()))?
                .to_owned()
        }
        (None, Some(true), None, _) => {
            limit_flow_start(state.rate_limiter.as_ref(), caller).await?;
            let (url, updated) = chooser_login(&state, &token, &id, jar, &headers).await?;
            jar = updated;
            url
        }
        _ => {
            return Err(AuthError::Validation(pyratite_engine::ValidationError::Field {
                field: "account_id",
                message: "choose one account or use another account".into(),
            })
            .into());
        }
    };
    Ok((jar, Json(serde_json::json!({"redirect_to":target}))).into_response())
}

pub(crate) async fn resume_login(
    State(state): State<Arc<AsState>>,
    ClientOf(caller): ClientOf,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = crate::extract::browser_cookie(&headers)?.ok_or(AuthError::InvalidToken)?;
    let (payload, session, registration) = state
        .engine
        .take_chooser_request(&ChooserCredential::Browser(token.clone()), &id, true)
        .await?;
    let expected = session.ok_or(AuthError::InvalidToken)?;
    let account = state.engine.account_for_session(&token, expected).await?;
    let selected = resolve_authorization_session(&state, &headers, Some(account)).await?;
    if *selected.0.id.as_uuid() != expected {
        return Err(AuthError::InvalidToken.into());
    }
    let query = serde_json::from_value(payload).map_err(|e| AuthError::Internal(e.into()))?;
    Ok(authorize_query(
        &state,
        caller,
        query,
        &headers,
        None,
        Some(selected),
        Some(registration),
    )
    .await)
}
