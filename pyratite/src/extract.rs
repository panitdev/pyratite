use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;

use crate::traits::AuthProvider;
use crate::*;

pub struct AuthSession(pub Session);

#[derive(Debug)]
pub enum AuthRejection {
    Unauthorized(String),
    ServiceUnavailable(String),
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, msg).into_response(),
            Self::ServiceUnavailable(msg) => (StatusCode::SERVICE_UNAVAILABLE, msg).into_response(),
        }
    }
}

impl<S> FromRequestParts<S> for AuthSession
where
    S: Send + Sync + AsRef<Arc<dyn AuthProvider>>,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let provider: &Arc<dyn AuthProvider> = state.as_ref();

        match resolve_request_parts(provider, parts, true).await {
            Ok(resolved) => Ok(AuthSession(resolved.session)),
            Err(AuthError::InvalidToken | AuthError::SessionExpired) => Err(
                AuthRejection::Unauthorized("invalid or expired session".into()),
            ),
            Err(AuthError::IdentityDisabled) => {
                Err(AuthRejection::Unauthorized("identity disabled".into()))
            }
            Err(AuthError::Unavailable | AuthError::Timeout) => Err(
                AuthRejection::ServiceUnavailable("auth service unavailable".into()),
            ),
            Err(_) => Err(AuthRejection::ServiceUnavailable(
                "internal auth error".into(),
            )),
        }
    }
}

pub(crate) const ACCOUNT_HEADER: &str = "x-pyratite-account";
pub(crate) const BROWSER_COOKIE: &str = "pyratite_browser";
/// A login flow's cookie is named this, then the flow's id.
#[cfg(feature = "router")]
pub(crate) const FLOW_COOKIE_PREFIX: &str = "pyratite_flow_";

#[derive(Clone)]
pub(crate) struct ResolvedSession {
    pub session: Session,
    // Read only by the browser routes.
    #[cfg_attr(not(feature = "router"), allow(dead_code))]
    pub account_id: Option<uuid::Uuid>,
    cookie_authenticated: bool,
}

#[derive(Clone, Default)]
struct SessionCache(Vec<(Arc<dyn AuthProvider>, ResolvedSession)>);

pub(crate) async fn resolve_request_parts(
    provider: &Arc<dyn AuthProvider>,
    parts: &mut Parts,
    allow_bearer: bool,
) -> Result<ResolvedSession, AuthError> {
    if let Some(cache) = parts.extensions.get::<SessionCache>() {
        if let Some((_, resolved)) = cache.0.iter().find(|(source, resolved)| {
            Arc::ptr_eq(source, provider) && (allow_bearer || resolved.cookie_authenticated)
        }) {
            return Ok(resolved.clone());
        }
    }
    let resolved = resolve_request(provider.as_ref(), &parts.headers, allow_bearer).await?;
    parts
        .extensions
        .get_or_insert_default::<SessionCache>()
        .0
        .push((provider.clone(), resolved.clone()));
    Ok(resolved)
}

/// Each cookie sent under `name`, in order, as `parse` reads it; `None` for a
/// malformed one. Read from the wire, because `CookieJar` drops undecodable
/// values and repeated names.
fn cookies_named<T>(
    headers: &http::HeaderMap,
    name: &str,
    parse: fn(&str) -> Option<T>,
) -> Vec<Option<T>> {
    let mut found = Vec::new();
    for header in headers.get_all(http::header::COOKIE) {
        for pair in header.as_bytes().split(|byte| *byte == b';') {
            let mut fields = pair.trim_ascii().splitn(2, |byte| *byte == b'=');
            if fields.next().unwrap_or_default().trim_ascii() != name.as_bytes() {
                continue;
            }
            found.push(
                fields
                    .next()
                    .and_then(|raw| std::str::from_utf8(raw).ok())
                    .and_then(parse),
            );
        }
    }
    found
}

fn browser_cookies(headers: &http::HeaderMap) -> Vec<Option<BrowserSessionToken>> {
    cookies_named(headers, BROWSER_COOKIE, BrowserSessionToken::from_raw)
}

/// The tokens sent in the cookie of login flow `id`. A browser can hold both a
/// host-only cookie and one for the domain; either will do.
#[cfg(feature = "router")]
pub(crate) fn flow_cookies(headers: &http::HeaderMap, id: &str) -> Vec<pyratite_engine::FlowToken> {
    let name = format!("{FLOW_COOKIE_PREFIX}{id}");
    cookies_named(headers, &name, pyratite_engine::FlowToken::from_raw)
        .into_iter()
        .flatten()
        .collect()
}

/// How many browser cookies the request carries, usable or not.
#[cfg(feature = "router")]
pub(crate) fn browser_cookie_count(headers: &http::HeaderMap) -> usize {
    browser_cookies(headers).len()
}

/// The credential in the browser cookie. A malformed cookie, or more than one,
/// is `InvalidToken`: neither may fall back to another credential, and there
/// is no telling which of several is this browser's own. Sign-in is the way
/// out of both; it reads the cookie with [`sign_in_browser_cookie`].
pub(crate) fn browser_cookie(
    headers: &http::HeaderMap,
) -> Result<Option<BrowserSessionToken>, AuthError> {
    match browser_cookies(headers).as_mut_slice() {
        [] => Ok(None),
        [token] => token.take().map(Some).ok_or(AuthError::InvalidToken),
        _ => Err(AuthError::InvalidToken),
    }
}

/// [`browser_cookie`] for the login flow. A cookie it cannot read is a token
/// no browser session has, which the engine disregards for a plain sign-in and
/// refuses for anything else.
#[cfg(feature = "router")]
pub(crate) fn sign_in_browser_cookie(headers: &http::HeaderMap) -> Option<BrowserSessionToken> {
    browser_cookie(headers).unwrap_or_else(|_| Some(BrowserSessionToken::generate()))
}

pub(crate) async fn resolve_request(
    provider: &dyn AuthProvider,
    headers: &http::HeaderMap,
    allow_bearer: bool,
) -> Result<ResolvedSession, AuthError> {
    let headers = &*crate::surge::canonical_headers(headers);
    let jar = CookieJar::from_headers(headers);
    let mut selectors = headers.get_all(ACCOUNT_HEADER).iter();
    let selector = selectors
        .next()
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or(AuthError::InvalidToken)
        })
        .transpose()?;
    if selectors.next().is_some() {
        return Err(AuthError::InvalidToken);
    }
    if let Some(token) = browser_cookie(headers)? {
        let (account_id, session) = provider.resolve_browser_session(&token, selector).await?;
        return Ok(ResolvedSession {
            session,
            account_id: Some(account_id),
            cookie_authenticated: true,
        });
    }
    if selector.is_some() {
        return Err(AuthError::InvalidToken);
    }

    let (session, cookie_authenticated) = if let Some(cookie) = jar.get("pyratite_session") {
        match SessionToken::from_raw(cookie.value()) {
            Some(token) => (provider.verify_browser_cookie(token).await?, true),
            None if allow_bearer => (provider.verify_session(None).await?, false),
            None => return Err(AuthError::InvalidToken),
        }
    } else if allow_bearer {
        let token = headers
            .get("authorization")
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .and_then(SessionToken::from_raw);
        (provider.verify_session(token).await?, false)
    } else {
        return Err(AuthError::InvalidToken);
    };
    Ok(ResolvedSession {
        session,
        account_id: None,
        cookie_authenticated,
    })
}

/// Cheap anti-CSRF gate for cookie-authenticated, state-changing endpoints:
/// requires `X-Pyratite-CSRF: 1`. A cross-origin form post or plain `<img>`/
/// navigation can't set a custom header, so this alone blocks classic CSRF
/// without needing a token round-trip. Combine with CORS, not instead of it.
pub async fn require_header_csrf(
    req: axum::extract::Request,
    next: Next,
) -> Result<Response, AuthRejection> {
    let ok = crate::surge::canonical_headers(req.headers())
        .get("x-pyratite-csrf")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "1");

    if !ok {
        return Err(AuthRejection::Unauthorized(
            "missing X-Pyratite-CSRF header".into(),
        ));
    }
    Ok(next.run(req).await)
}

#[cfg(all(test, feature = "test-provider"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn invalid_browser_credentials_and_selectors_fail_closed() {
        let provider = TestProvider::new(TestConfig::default()).unwrap();
        let mut headers = http::HeaderMap::new();
        let legacy = SessionToken::generate();
        let cookie = format!("pyratite_session={}", legacy.expose_secret());
        headers.insert(http::header::COOKIE, cookie.parse().unwrap());
        assert!(resolve_request(&provider, &headers, false).await.is_ok());
        for browser in ["invalid", "", "%ff"] {
            headers.insert(
                http::header::COOKIE,
                format!("{cookie}; {BROWSER_COOKIE}={browser}")
                    .parse()
                    .unwrap(),
            );
            assert!(matches!(
                resolve_request(&provider, &headers, false).await,
                Err(AuthError::InvalidToken)
            ));
        }
        headers.insert(http::header::COOKIE, cookie.parse().unwrap());
        headers.insert(
            ACCOUNT_HEADER,
            uuid::Uuid::nil().to_string().parse().unwrap(),
        );
        assert!(matches!(
            resolve_request(&provider, &headers, false).await,
            Err(AuthError::InvalidToken)
        ));
    }
    #[tokio::test]
    async fn malformed_browser_fields_override_legacy_credentials() {
        let provider = TestProvider::new(TestConfig::default()).unwrap();
        for bad in [b"pyratite_browser".as_slice(), b"pyratite_browser=\xff"] {
            let mut headers = http::HeaderMap::new();
            headers.append(
                http::header::COOKIE,
                format!("pyratite_session={}", SessionToken::generate().expose_secret())
                    .parse()
                    .unwrap(),
            );
            headers.append(
                http::header::COOKIE,
                http::HeaderValue::from_bytes(bad).unwrap(),
            );
            assert!(matches!(
                resolve_request(&provider, &headers, true).await,
                Err(AuthError::InvalidToken)
            ));
        }
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::COOKIE,
            "pyratite_session=malformed".parse().unwrap(),
        );
        assert!(resolve_request(&provider, &headers, true).await.is_ok());
        assert!(resolve_request(&provider, &headers, false).await.is_err());
    }

    #[tokio::test]
    async fn cached_selection_is_scoped_to_provider_and_credential_kind() {
        let first: Arc<dyn AuthProvider> =
            Arc::new(TestProvider::new(TestConfig::default()).unwrap());
        let second: Arc<dyn AuthProvider> =
            Arc::new(TestProvider::new(TestConfig::default()).unwrap());
        let token = SessionToken::generate();
        let (mut parts, _) = http::Request::builder()
            .header(
                http::header::AUTHORIZATION,
                format!("Bearer {}", token.expose_secret()),
            )
            .body(())
            .unwrap()
            .into_parts();
        resolve_request_parts(&first, &mut parts, true)
            .await
            .unwrap();
        assert!(
            resolve_request_parts(&first, &mut parts, false)
                .await
                .is_err()
        );

        let (mut parts, _) = http::Request::builder()
            .header(
                http::header::COOKIE,
                format!("pyratite_session={}", token.expose_secret()),
            )
            .body(())
            .unwrap()
            .into_parts();
        let a = resolve_request_parts(&first, &mut parts, true)
            .await
            .unwrap();
        let b = resolve_request_parts(&second, &mut parts, false)
            .await
            .unwrap();
        assert_ne!(a.session.id, b.session.id);
        let again = resolve_request_parts(&first, &mut parts, false)
            .await
            .unwrap();
        assert_eq!(again.session.issued_at, a.session.issued_at);
    }
}
