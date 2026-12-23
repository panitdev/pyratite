use async_trait::async_trait;
use pyratite_engine::types::*;

/// A trusted registration. `identifier` is a bare name or `local@domain`,
/// resolved like the service API's `POST /v1/register`: a bare name lands in
/// the provider's bare-identifier directory, and `local@domain` needs a
/// verified domain.
#[derive(Debug)]
pub struct RegisterRequest {
    pub identifier: String,
    pub password: Password,
    pub display_name: String,
}

/// The identity to create when an external link resolves to nobody.
/// `identifier` is resolved like [`RegisterRequest::identifier`]. A returning
/// link ignores the seed entirely, unresolvable identifier included.
#[derive(Debug, Clone)]
pub struct LinkSeed {
    pub identifier: String,
    pub display_name: String,
}

/// Trusted, programmatic auth surface. These methods are **unthrottled** —
/// they carry no rate limiting, CSRF, or CORS policy of their own. Callers
/// invoking them directly (service-to-service, CLI, tests) are assumed to
/// already be inside a trust boundary.
///
/// Untrusted input (a browser, a public form) must go through the browser
/// router instead (`browser_router()`), which wraps these same methods with
/// rate limiting, CORS, and CSRF before ever calling them.
#[async_trait]
pub trait AuthProvider: Send + Sync {
    /// `None` means the request carried no usable session token. Each
    /// provider decides whether that authenticates the request.
    async fn verify_session(&self, token: Option<SessionToken>) -> Result<Session, AuthError>;

    /// Validate a legacy browser cookie against current session state.
    async fn verify_browser_cookie(&self, token: SessionToken) -> Result<Session, AuthError> {
        self.verify_session(Some(token)).await
    }

    /// Resolve a browser credential and optional browser-local membership.
    async fn resolve_browser_session(
        &self,
        _token: &BrowserSessionToken,
        _selector: Option<uuid::Uuid>,
    ) -> Result<(uuid::Uuid, Session), AuthError> {
        Err(AuthError::InvalidToken)
    }

    async fn revoke_session(&self, token: &SessionToken) -> Result<(), AuthError>;

    async fn revoke_all_sessions(&self, id: IdentityId) -> Result<u64, AuthError>;

    async fn identity(&self, id: IdentityId) -> Result<Identity, AuthError>;

    /// Look up an identity by sign-in identifier: a bare name or
    /// `local@domain`. Anything that does not resolve is `NotFound`.
    async fn identity_by_identifier(&self, identifier: &str) -> Result<Identity, AuthError>;

    async fn update_profile(
        &self,
        id: IdentityId,
        patch: ProfilePatch,
    ) -> Result<Identity, AuthError>;

    /// Creates an identity only. Mints no session — pair with
    /// `authenticate_password` if you need one, or prefer
    /// `register_and_authenticate` for the atomic path.
    async fn register(&self, req: RegisterRequest) -> Result<Identity, AuthError>;

    /// Atomically creates an identity and mints a session for it: one
    /// identity + one session, or neither. Never re-authenticates.
    async fn register_and_authenticate(
        &self,
        req: RegisterRequest,
    ) -> Result<IssuedSession, AuthError>;

    /// Authenticate by sign-in identifier and password. An identifier that
    /// resolves to nobody fails exactly like a wrong password.
    ///
    /// An identity with a confirmed TOTP gets no session here: the call fails
    /// with [`AuthError::TotpRequired`], and
    /// [`authenticate_totp`](Self::authenticate_totp) completes the login.
    async fn authenticate_password(
        &self,
        identifier: &str,
        password: &Password,
    ) -> Result<IssuedSession, AuthError>;

    /// Complete a login that `authenticate_password` left pending, with a
    /// code from the user's authenticator. The token works once, for ten
    /// minutes, and only for the service or process it was issued to.
    ///
    /// A wrong or already used code is `InvalidCredentials`, and the login
    /// stays pending for another try. After five of them, or once the token
    /// is too old, it is `SessionExpired`: start again with the password. An
    /// unknown or used token is `InvalidToken`.
    ///
    /// Unlike the rest of this trait, code checks are throttled: an identity
    /// gets ten per fifteen minutes, shared with browser sign-in.
    async fn authenticate_totp(
        &self,
        login: &PendingLoginToken,
        code: &str,
    ) -> Result<IssuedSession, AuthError>;

    /// Sign in through an external provider, creating the identity on first
    /// sight. `seed` is consulted only when the link resolves to nobody, so a
    /// callback can pass the same value every time without knowing whether it
    /// is handling a signup or a returning user. On a signup, an identifier
    /// that does not resolve (unknown or unverified domain, or a bare name
    /// with bare identifiers disabled) is `NotFound` and creates nothing.
    ///
    /// Only *verified* links authenticate. Pyratite cannot check an external
    /// account itself, so reaching this method is the caller's assertion that
    /// it already established proof of control — the OAuth code exchange
    /// completed, or the emailed token came back.
    ///
    /// The external provider vouches for the user, so this asks for no TOTP
    /// code, even when the identity has a confirmed TOTP.
    async fn authenticate_by_link(
        &self,
        provider: &str,
        subject: &str,
        seed: &LinkSeed,
    ) -> Result<LinkAuth, AuthError> {
        let _ = (provider, subject, seed);
        Err(AuthError::Forbidden)
    }

    /// Attach a provider account to an identity that already exists, or
    /// confirm one already attached. Distinct from signing in through a link:
    /// binding a subject to an established account is how an account takeover
    /// would be staged, so it is a separate capability.
    ///
    /// Without `verified`, a link already verified stays verified. With it, a
    /// link replaces an unverified one held by another identity; a verified
    /// one stays where it is, and the call fails.
    async fn link_identity(
        &self,
        identity_id: IdentityId,
        provider: &str,
        subject: &str,
        verified: bool,
    ) -> Result<IdentityLink, AuthError> {
        let _ = (identity_id, provider, subject, verified);
        Err(AuthError::Forbidden)
    }

    async fn identity_links(
        &self,
        identity_id: IdentityId,
    ) -> Result<Vec<IdentityLink>, AuthError> {
        let _ = identity_id;
        Err(AuthError::Forbidden)
    }

    async fn unlink_identity(
        &self,
        identity_id: IdentityId,
        provider: &str,
        subject: &str,
    ) -> Result<(), AuthError> {
        let _ = (identity_id, provider, subject);
        Err(AuthError::Forbidden)
    }

    /// Best-effort background maintenance (session GC, flow expiry, ...).
    /// Mounting an embedded browser router drives this periodically; a
    /// provider with no router mounted on it does no background work by
    /// itself unless the caller runs `pyratite::router::spawn_maintenance`.
    /// Default no-op so providers that have nothing to sweep (e.g.
    /// `RemoteProvider`) need not implement it.
    async fn run_maintenance(&self) -> Result<(), AuthError> {
        Ok(())
    }

    /// Builds the browser-facing router at `/v1`. Each provider builds its
    /// own variant: `EmbeddedProvider` runs handlers locally against its
    /// Engine; `RemoteProvider` reverse-proxies to the remote pyratite-server.
    /// The consumer mounts the result without caring which mode is active.
    ///
    /// The default is a router that answers every request with 501, so a
    /// provider that has no browser perimeter degrades the way the rest of
    /// this trait does — an error response — rather than taking the
    /// process down mid-request.
    #[cfg(feature = "router")]
    fn browser_router(
        self: std::sync::Arc<Self>,
        config: crate::router::BrowserRouterConfig,
    ) -> axum::Router {
        let _ = config;
        // Scoped under `/v1` rather than left as a bare top-level
        // fallback: merging two routers that both define one panics, and
        // this router gets merged into the application's.
        axum::Router::new().nest(
            "/v1",
            axum::Router::new().fallback(|| async {
                (
                    axum::http::StatusCode::NOT_IMPLEMENTED,
                    axum::Json(serde_json::json!({
                        "error": "not_implemented",
                        "message": "this AuthProvider does not implement browser_router()",
                    })),
                )
            }),
        )
    }
}
