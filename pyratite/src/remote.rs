use std::time::Duration;

use async_trait::async_trait;
use moka::future::Cache;
use reqwest::Client;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use tracing::{error, warn};
use url::Url;

use crate::traits::AuthProvider;
use crate::*;

/// End-user address asserted by an authenticated service.
pub const CLIENT_IP_HEADER: &str = "x-pyratite-client-ip";

pub struct RemoteConfig {
    pub base_url: Url,
    pub service_token: SecretString,
    pub cache_ttl: Duration,
    pub cache_max_entries: u64,
    pub timeout: Duration,
}

#[derive(Clone)]
pub struct RemoteProvider {
    client_ip: Option<std::net::IpAddr>,
    client: Client,
    base_url: Url,
    service_token: SecretString,
    cache: Cache<Vec<u8>, Session>,
}

impl RemoteProvider {
    pub fn new(config: RemoteConfig) -> Result<Self, anyhow::Error> {
        // Redirects are never this client's to resolve. It serves two callers, and
        // following breaks one of them badly: `browser_router`'s proxy exists to hand
        // upstream's response back to the browser, and upstream answers `GET /v1/login`
        // with a 303 to the auth UI. Followed here, the browser instead receives that
        // page's HTML under *this* service's origin — root-relative assets 404, and the
        // `flow` id, which only ever lived in the `Location` header, is lost. The
        // service-token API calls are the other caller; they expect JSON and have no
        // redirect to follow.
        let client = Client::builder()
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        let cache = Cache::builder()
            .max_capacity(config.cache_max_entries)
            .time_to_live(config.cache_ttl)
            .build();

        Ok(Self {
            client_ip: None,
            client,
            base_url: config.base_url,
            service_token: config.service_token,
            cache,
        })
    }

    /// A request-scoped handle for direct authentication. Supply the address
    /// from a trusted connection or proxy, never a raw browser header.
    pub fn with_client_ip(&self, ip: std::net::IpAddr) -> Self {
        Self { client_ip: Some(ip), ..self.clone() }
    }

    fn direct_auth(&self, path: &str) -> reqwest::RequestBuilder {
        let request = self.authed(reqwest::Method::POST, path);
        match self.client_ip {
            Some(ip) => request.header(CLIENT_IP_HEADER, ip.to_string()),
            None => request,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url.as_str().trim_end_matches('/'))
    }

    fn authed(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, self.url(path))
            .bearer_auth(self.service_token.expose_secret())
    }

    fn map_error(status: reqwest::StatusCode, body: &serde_json::Value) -> AuthError {
        let error_code = body.get("error").and_then(|v| v.as_str()).unwrap_or("");
        // Handled apart from the rest: its body carries a token, which must
        // not reach a log.
        if error_code == "totp_required" {
            return Self::pending_login(body).map_or_else(
                || AuthError::Internal(anyhow::anyhow!("malformed totp_required response")),
                AuthError::TotpRequired,
            );
        }
        let err: AuthError = match error_code {
            "invalid_token" => AuthError::InvalidToken,
            "session_expired" => AuthError::SessionExpired,
            "identity_disabled" => AuthError::IdentityDisabled,
            "invalid_credentials" => AuthError::InvalidCredentials,
            "signup_not_allowed" => AuthError::SignupNotAllowed,
            "username_taken" => AuthError::UsernameTaken,
            "not_found" => AuthError::NotFound,
            "forbidden" => AuthError::Forbidden,
            "scope_not_granted" => AuthError::ScopeNotGranted,
            "rate_limited" => AuthError::RateLimited {
                retry_after: Duration::from_secs(
                    body.get("retry_after")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(60),
                ),
            },
            _ if status.is_server_error() => AuthError::Unavailable,
            _ => AuthError::Internal(anyhow::anyhow!("unexpected error: {status} {body}")),
        };
        if matches!(err, AuthError::Unavailable | AuthError::Internal(_)) {
            warn!(
                status = %status.as_u16(),
                error_code,
                body = %body,
                "pyratite server returned error"
            );
        }
        err
    }

    fn pending_login(body: &serde_json::Value) -> Option<PendingLogin> {
        Some(PendingLogin {
            token: PendingLoginToken::from_raw(body.get("login_token")?.as_str()?)?,
            expires_at: body.get("expires_at")?.as_str()?.parse().ok()?,
        })
    }

    fn token_cache_key(token: &SessionToken) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(token.expose_secret().as_bytes());
        hasher.finalize().to_vec()
    }

    fn map_reqwest_err(e: reqwest::Error) -> AuthError {
        if e.is_timeout() {
            warn!(error = %e, "pyratite server request timed out");
            AuthError::Timeout
        } else {
            error!(error = %e, "pyratite server unreachable");
            AuthError::Unavailable
        }
    }

    async fn parse_or_error<T: serde::de::DeserializeOwned>(
        resp: reqwest::Response,
    ) -> Result<T, AuthError> {
        let status = resp.status();
        if status.is_success() {
            resp.json().await.map_err(|e| AuthError::Internal(e.into()))
        } else {
            let body: serde_json::Value = resp.json().await.unwrap_or_default();
            Err(Self::map_error(status, &body))
        }
    }

    async fn parse_issued_session(resp: reqwest::Response) -> Result<IssuedSession, AuthError> {
        #[derive(serde::Deserialize)]
        struct IssuedSessionResponse {
            session: Session,
            token: String,
        }

        let body: IssuedSessionResponse = Self::parse_or_error(resp).await?;
        let token = SessionToken::from_raw(&body.token)
            .ok_or_else(|| AuthError::Internal(anyhow::anyhow!("server returned invalid token")))?;
        Ok(IssuedSession::new(body.session, token))
    }

    async fn parse_link_auth(resp: reqwest::Response) -> Result<LinkAuth, AuthError> {
        #[derive(serde::Deserialize)]
        struct LinkAuthResponse {
            session: Session,
            token: String,
            created: bool,
        }

        let body: LinkAuthResponse = Self::parse_or_error(resp).await?;
        let token = SessionToken::from_raw(&body.token)
            .ok_or_else(|| AuthError::Internal(anyhow::anyhow!("server returned invalid token")))?;
        Ok(LinkAuth::new(
            IssuedSession::new(body.session, token),
            body.created,
        ))
    }
}

#[async_trait]
impl AuthProvider for RemoteProvider {
    async fn verify_session(&self, token: Option<SessionToken>) -> Result<Session, AuthError> {
        let token = token.ok_or(AuthError::InvalidToken)?;
        let cache_key = Self::token_cache_key(&token);

        // An expired one is asked for again, so that the server's answer
        // decides.
        if let Some(session) = self.cache.get(&cache_key).await
            && session.expires_at > chrono::Utc::now()
        {
            return Ok(session);
        }

        let session = self.verify_browser_cookie(token).await?;
        self.cache.insert(cache_key, session.clone()).await;
        Ok(session)
    }

    async fn verify_browser_cookie(&self, token: SessionToken) -> Result<Session, AuthError> {
        let resp = self
            .authed(reqwest::Method::POST, "/v1/sessions/verify")
            .json(&serde_json::json!({ "token": token.expose_secret() }))
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;
        Self::parse_or_error(resp).await
    }

    async fn resolve_browser_session(
        &self,
        token: &BrowserSessionToken,
        selector: Option<uuid::Uuid>,
    ) -> Result<(uuid::Uuid, Session), AuthError> {
        #[derive(serde::Deserialize)]
        struct Resolution {
            account_id: uuid::Uuid,
            session: Session,
        }

        let resp = self
            .authed(reqwest::Method::POST, "/v1/sessions/resolve-browser")
            .json(&serde_json::json!({ "token": token.expose_secret(), "account_id": selector }))
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;
        let resolved: Resolution = Self::parse_or_error(resp).await?;
        Ok((resolved.account_id, resolved.session))
    }

    async fn revoke_session(&self, token: &SessionToken) -> Result<(), AuthError> {
        let cache_key = Self::token_cache_key(token);
        self.cache.invalidate(&cache_key).await;

        let resp = self
            .authed(reqwest::Method::POST, "/v1/sessions/revoke")
            .json(&serde_json::json!({ "token": token.expose_secret() }))
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;

        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            let body: serde_json::Value = resp.json().await.unwrap_or_default();
            Err(Self::map_error(status, &body))
        }
    }

    async fn revoke_all_sessions(&self, id: IdentityId) -> Result<u64, AuthError> {
        let resp = self
            .authed(
                reqwest::Method::POST,
                &format!("/v1/identities/{id}/revoke-sessions"),
            )
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;

        let body: serde_json::Value = Self::parse_or_error(resp).await?;
        Ok(body.get("revoked").and_then(|v| v.as_u64()).unwrap_or(0))
    }

    async fn identity(&self, id: IdentityId) -> Result<Identity, AuthError> {
        let resp = self
            .authed(reqwest::Method::GET, &format!("/v1/identities/{id}"))
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;

        Self::parse_or_error(resp).await
    }

    // Username-based provider methods use the server's configured bare directory.
    // Explicit email/directory lookups are exposed by the service API itself.
    async fn identity_by_identifier(&self, identifier: &str) -> Result<Identity, AuthError> {
        let resp = self
            .authed(reqwest::Method::GET, "/v1/identities")
            .query(&[("identifier", identifier)])
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;

        Self::parse_or_error(resp).await
    }

    async fn update_profile(
        &self,
        id: IdentityId,
        patch: ProfilePatch,
    ) -> Result<Identity, AuthError> {
        let resp = self
            .authed(
                reqwest::Method::PATCH,
                &format!("/v1/identities/{id}/profile"),
            )
            .json(&patch)
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;

        Self::parse_or_error(resp).await
    }

    async fn register(&self, req: RegisterRequest) -> Result<Identity, AuthError> {
        let resp = self
            .direct_auth("/v1/register")
            .json(&serde_json::json!({
                "identifier": req.identifier,
                "password": req.password.expose(),
                "display_name": req.display_name,
            }))
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;

        Self::parse_or_error(resp).await
    }

    async fn register_and_authenticate(
        &self,
        req: RegisterRequest,
    ) -> Result<IssuedSession, AuthError> {
        let resp = self
            .direct_auth("/v1/register-and-authenticate")
            .json(&serde_json::json!({
                "identifier": req.identifier,
                "password": req.password.expose(),
                "display_name": req.display_name,
            }))
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;

        Self::parse_issued_session(resp).await
    }

    async fn authenticate_password(
        &self,
        identifier: &str,
        password: &Password,
    ) -> Result<IssuedSession, AuthError> {
        let resp = self
            .direct_auth("/v1/authenticate/password")
            .json(&serde_json::json!({
                "identifier": identifier,
                "password": password.expose(),
            }))
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;

        Self::parse_issued_session(resp).await
    }

    async fn authenticate_totp(
        &self,
        login: &PendingLoginToken,
        code: &str,
    ) -> Result<IssuedSession, AuthError> {
        let resp = self
            .direct_auth("/v1/authenticate/totp")
            .json(&serde_json::json!({
                "login_token": login.expose_secret(),
                "code": code,
            }))
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;

        Self::parse_issued_session(resp).await
    }

    async fn authenticate_by_link(
        &self,
        provider: &str,
        subject: &str,
        seed: &LinkSeed,
    ) -> Result<LinkAuth, AuthError> {
        let resp = self
            .authed(reqwest::Method::POST, "/v1/authenticate/link")
            .json(&serde_json::json!({
                "provider": provider,
                "subject": subject,
                "seed": {
                    "identifier": seed.identifier,
                    "display_name": seed.display_name,
                },
            }))
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;

        Self::parse_link_auth(resp).await
    }

    async fn link_identity(
        &self,
        identity_id: IdentityId,
        provider: &str,
        subject: &str,
        verified: bool,
    ) -> Result<IdentityLink, AuthError> {
        let resp = self
            .authed(
                reqwest::Method::POST,
                &format!("/v1/identities/{identity_id}/links"),
            )
            .json(&serde_json::json!({
                "provider": provider,
                "subject": subject,
                "verified": verified,
            }))
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;

        Self::parse_or_error(resp).await
    }

    async fn identity_links(
        &self,
        identity_id: IdentityId,
    ) -> Result<Vec<IdentityLink>, AuthError> {
        let resp = self
            .authed(
                reqwest::Method::GET,
                &format!("/v1/identities/{identity_id}/links"),
            )
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;

        Self::parse_or_error(resp).await
    }

    async fn unlink_identity(
        &self,
        identity_id: IdentityId,
        provider: &str,
        subject: &str,
    ) -> Result<(), AuthError> {
        let resp = self
            .authed(
                reqwest::Method::DELETE,
                &format!("/v1/identities/{identity_id}/links"),
            )
            .json(&serde_json::json!({
                "provider": provider,
                "subject": subject,
            }))
            .send()
            .await
            .map_err(Self::map_reqwest_err)?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        Err(Self::map_error(status, &body))
    }

    #[cfg(feature = "router")]
    fn browser_router(
        self: std::sync::Arc<Self>,
        config: crate::router::BrowserRouterConfig,
    ) -> axum::Router {
        // An authorization server has exactly one issuer identity, so this is
        // the one browser route a service must never proxy. A service
        // answering `/oauth2/token` on its own origin would be minting tokens
        // under central's `iss`; the client-side issuer check would then fail
        // quietly, in ways that look like clock skew. Warn and ignore.
        #[cfg(feature = "oauth-as")]
        if config.oauth_as.is_some() {
            tracing::warn!(
                "oauth_as is set on a RemoteProvider and is being ignored: the OAuth \
                 authorization server is mounted by central only (internal/oauth-as.md §2)"
            );
        }

        crate::router::proxy_browser_router(crate::router::ProxyConfig {
            upstream_base_url: self.base_url.clone(),
            cookie_domain: config.cookie_domain,
            auth_ui_origin: config.auth_ui_origin,
            session_cors_origins: config.session_cors_origins,
            browser_public_origin: config.browser_public_origin,
            trusted_proxies: config.trusted_proxies,
            service_token: self.service_token.clone(),
            client: self.client.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_cached_session_is_used_only_until_it_expires() {
        let provider = RemoteProvider::new(RemoteConfig {
            // Nothing listens here, so only the cache can answer.
            base_url: "http://127.0.0.1:1".parse().unwrap(),
            service_token: "test".to_owned().into(),
            cache_ttl: Duration::from_secs(3600),
            cache_max_entries: 10,
            timeout: Duration::from_secs(5),
        })
        .unwrap();
        for (lifetime, cached) in [(60, true), (-1, false)] {
            let now = chrono::Utc::now();
            let session: Session = serde_json::from_value(serde_json::json!({
                "directory_id": uuid::Uuid::new_v4(),
                "directory_kind": "default",
                "username": "alice",
                "address": null,
                "address_id": uuid::Uuid::new_v4(),
                "id": uuid::Uuid::new_v4(),
                "identity": Identity::new(
                    IdentityId::from_uuid(uuid::Uuid::new_v4()),
                    uuid::Uuid::new_v4(),
                    Username::new("alice").unwrap(),
                    "Alice".into(),
                    None,
                    IdentityState::Active,
                ),
                "issued_at": now - chrono::Duration::hours(1),
                "expires_at": now + chrono::Duration::seconds(lifetime),
                "authenticated_via": "password",
            }))
            .unwrap();
            let token = SessionToken::generate();
            let key = RemoteProvider::token_cache_key(&token);
            provider.cache.insert(key, session).await;
            let result = provider.verify_session(Some(token)).await;
            assert_eq!(result.is_ok(), cached, "{result:?}");
        }
    }

    #[tokio::test]
    async fn direct_auth_ip_is_request_scoped() {
        let provider = RemoteProvider::new(RemoteConfig {
            base_url: "https://auth.example.com".parse().unwrap(),
            service_token: "test".to_owned().into(),
            cache_ttl: Duration::from_secs(60),
            cache_max_entries: 10,
            timeout: Duration::from_secs(5),
        })
        .unwrap();
        let scoped = provider.with_client_ip("2001:db8::1".parse().unwrap());
        let path = "/v1/authenticate/password";
        let request = scoped.direct_auth(path).build().unwrap();
        assert_eq!(request.headers()[CLIENT_IP_HEADER], "2001:db8::1");
        let original = provider.direct_auth(path).build().unwrap();
        assert!(!original.headers().contains_key(CLIENT_IP_HEADER));
    }
}
