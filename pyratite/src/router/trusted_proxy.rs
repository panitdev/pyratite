//! Trust boundary for the reverse-proxied browser perimeter.
//!
//! A `RemoteProvider` mounts a proxy in front of this router, so every
//! browser request central sees arrives from the *service's* IP, not the
//! end user's. Rate limiting keyed on the peer address would then collapse
//! the whole service's user base into one bucket (`authenticate` is
//! 10/15min per IP — a handful of failed logins would lock everyone out).
//!
//! The proxy therefore states the end user's address in
//! `X-Pyratite-Client-Ip`, and proves it may do so with a service token in
//! `X-Pyratite-Service-Token` carrying the `browser_proxy` grant. A claim
//! without a valid token is rejected outright rather than ignored, so a
//! browser cannot spoof its way out of a rate-limit bucket.
//!
//! Without a claim, the address is the peer's, or what a reverse proxy named
//! in `TrustedProxies` says.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use moka::future::Cache;
use serde_json::json;
use sha2::{Digest, Sha256};
use pyratite_engine::Engine;

use super::client_ip::{Client, TrustedProxies};
use super::error::ApiError;
use crate::AuthError;

/// States the end user's IP address on a proxied browser request.
pub(crate) use crate::CLIENT_IP_HEADER;
/// Proves the sender may make that statement.
pub(crate) const SERVICE_TOKEN_HEADER: &str = "x-pyratite-service-token";

/// Only newer proxies forward flow cookies back to us. Older ones would
/// accumulate a new cookie on every login without ever allowing eviction.
pub(crate) const FLOW_COOKIES_HEADER: &str = "x-pyratite-flow-cookies";

#[derive(Clone, Copy)]
pub(crate) struct LegacyProxy;

/// Grant a service token needs to front the browser perimeter.
pub(crate) const BROWSER_PROXY_GRANT: &str = "browser_proxy";

/// Verifying a service token is a DB round-trip, and the browser
/// perimeter is chatty (`/whoami` on every page load). Revocation is
/// visible within this window.
const TOKEN_CACHE_TTL: Duration = Duration::from_secs(60);

pub(crate) struct TrustedProxyState {
    engine: Arc<Engine>,
    proxies: TrustedProxies,
    /// token hash -> its service, if it carries `browser_proxy`. Absent means
    /// "not looked up yet", not "invalid" — invalid tokens are cached as
    /// `None` too, so a token-guessing loop still costs one lookup per
    /// distinct token rather than one per request. A lookup that failed is
    /// not a verdict and is not cached.
    verdicts: Cache<Vec<u8>, Option<uuid::Uuid>>,
}

impl TrustedProxyState {
    pub(crate) fn new(engine: Arc<Engine>, proxies: TrustedProxies) -> Self {
        Self {
            engine,
            proxies,
            verdicts: Cache::builder()
                .max_capacity(1024)
                .time_to_live(TOKEN_CACHE_TTL)
                .build(),
        }
    }

    async fn trusted_service(&self, token: &str) -> Result<Option<uuid::Uuid>, AuthError> {
        let hash = Sha256::digest(token.as_bytes()).to_vec();

        if let Some(verdict) = self.verdicts.get(&hash).await {
            return Ok(verdict);
        }

        let verdict = match self.engine.verify_service_token(&hash).await {
            Ok(svc) if svc.grants.iter().any(|g| g == BROWSER_PROXY_GRANT) => Some(svc.id),
            Ok(_) | Err(AuthError::InvalidToken) => None,
            Err(error) => return Err(error),
        };
        self.verdicts.insert(hash, verdict).await;
        Ok(verdict)
    }
}

/// Resolves proxy claims before any handler runs, and strips both headers
/// so nothing downstream can mistake an unverified claim for a verified
/// one.
pub(crate) async fn trusted_proxy(
    State(state): State<Arc<TrustedProxyState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let repeated = req.headers().get_all(CLIENT_IP_HEADER).iter().count() > 1;
    let claimed_ip = take_header(&mut req, CLIENT_IP_HEADER);
    let token = take_header(&mut req, SERVICE_TOKEN_HEADER);

    if claimed_ip.is_none() && token.is_none() {
        let ip = state.proxies.client_ip(req.extensions(), req.headers());
        req.extensions_mut().insert(Client::from(ip));
        return next.run(req).await;
    }

    let Some(token) = token else {
        // An IP claim with nothing backing it: refuse rather than ignore.
        // Ignoring would silently rate-limit the caller under the wrong
        // key, which is exactly the failure this header exists to avoid.
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "missing_service_token"})),
        )
            .into_response();
    };

    let service = match state.trusted_service(&token).await {
        Ok(Some(service)) => service,
        Ok(None) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "forbidden",
                    "message": format!("service token is missing the `{BROWSER_PROXY_GRANT}` grant"),
                })),
            )
                .into_response();
        }
        Err(error) => {
            tracing::warn!(%error, "could not look up a proxy's service token");
            return ApiError(error).into_response();
        }
    };

    let client = match claimed_ip.as_deref().map(str::parse) {
        Some(Ok(ip)) if !repeated => Client::Ip(ip),
        Some(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_request",
                    "message": format!("`{CLIENT_IP_HEADER}` is not a single IP address"),
                })),
            )
                .into_response();
        }
        // Authenticated but silent about the end user: the proxy could not
        // determine one. The peer address is the whole service, so the
        // user's is not known.
        None => Client::Unknown {
            service: Some(service),
        },
    };
    if take_header(&mut req, FLOW_COOKIES_HEADER).as_deref() != Some("1") {
        req.extensions_mut().insert(LegacyProxy);
    }
    req.extensions_mut().insert(client);

    next.run(req).await
}

fn take_header(req: &mut Request, name: &str) -> Option<String> {
    let value = req.headers_mut().remove(name)?;
    value.to_str().ok().map(str::to_owned)
}
