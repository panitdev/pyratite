//! The native addon behind `@pyratite/node`: Pyratite's embedded provider
//! and browser router, in-process in Node.
//!
//! A thin layer over the `pyratite` crate, with no auth logic of its own:
//!
//! - [`embedded`] maps a JS config object to [`pyratite::EmbeddedConfig`]
//!   and [`pyratite::router::BrowserRouterConfig`] ([`config`]), opens the
//!   provider and builds its browser router once.
//! - The [`Pyratite`] methods forward one to one to
//!   [`pyratite::AuthProvider`], the trusted API. Each returns a Promise;
//!   the future runs on the tokio runtime napi-rs owns in the addon.
//! - [`Pyratite::handle`] runs one HTTP request through the browser router
//!   in memory, with `tower::ServiceExt::oneshot` and no socket. The
//!   perimeter (rate limiting, CORS, CSRF, cookies) stays in Rust.
//! - Failures reject with a JS `Error` whose `code` is the service API's
//!   error code ([`error`]).
//!
//! The pepper, passwords and tokens become `SecretString`s as they cross
//! into Rust, and nothing here logs them.
//!
//! The database backend is fixed at compile time, so the addon is built once
//! per backend (the `postgres` and `sqlite` features).

#[cfg(all(feature = "postgres", feature = "sqlite"))]
compile_error!("pyratite-node is built for one backend: enable `postgres` or `sqlite`, not both");

pub mod config;
pub mod error;
pub mod http;
pub mod types;

use std::future::Future;
use std::sync::{Arc, Mutex};

use napi::bindgen_prelude::{Buffer, PromiseRaw, ToNapiValue};
use napi::Env;
use napi_derive::napi;
use pyratite::{AuthProvider, BrowserSessionToken, EmbeddedProvider, PendingLoginToken, SessionToken};

use crate::config::PyratiteConfig;
use crate::error::NodeError;
use crate::http::{HandledResponse, HttpRequest, HttpResponse};
use crate::types::{
    BrowserSession, Identity, IdentityLink, IssuedSession, LinkAuth, LinkSeed, ProfilePatch,
    RegisterRequest, Session,
};

/// The open provider, its router and its maintenance sweep. Dropping it
/// stops the sweep; the pool closes once in-flight calls let go of it.
struct Open {
    provider: Arc<EmbeddedProvider>,
    router: axum::Router,
    maintenance: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Open {
    fn drop(&mut self) {
        if let Some(sweep) = self.maintenance.take() {
            sweep.abort();
        }
    }
}

/// One embedded Pyratite: a database pool, the trusted API over it, and its
/// browser router. Open it with `embedded(config)`; one per process.
#[napi]
pub struct Pyratite {
    open: Arc<Mutex<Option<Open>>>,
}

/// Opens the embedded provider: connects, runs migrations, builds the
/// browser router and starts the maintenance sweep.
#[napi(ts_return_type = "Promise<Pyratite>")]
pub fn embedded<'env>(env: &'env Env, config: PyratiteConfig) -> napi::Result<PromiseRaw<'env, Pyratite>> {
    let mapped = config::map_config(config);
    spawn(env, async move { open(mapped?).await }, |open| Pyratite {
        open: Arc::new(Mutex::new(Some(open))),
    })
}

async fn open(
    (embedded, plan): (pyratite::EmbeddedConfig, config::RouterPlan),
) -> Result<Open, NodeError> {
    let provider = Arc::new(
        EmbeddedProvider::new(embedded)
            .await
            // Connection and migration failures: the message names the
            // database problem. The URL itself is never part of it.
            .map_err(|e| NodeError::new("unavailable", format!("could not open the database: {e}")))?,
    );
    let router = Arc::clone(&provider).browser_router(plan.router_config(&provider));
    let maintenance = (!plan.maintenance_interval.is_zero()).then(|| {
        pyratite::router::spawn_maintenance(
            Arc::clone(&provider) as Arc<dyn AuthProvider>,
            plan.maintenance_interval,
        )
    });
    Ok(Open {
        provider,
        router,
        maintenance,
    })
}

/// Runs `fut` on the addon's runtime, resolving with `map` of its output or
/// rejecting with a coded JS error.
fn spawn<'env, T, V, F, M>(env: &'env Env, fut: F, map: M) -> napi::Result<PromiseRaw<'env, V>>
where
    T: Send + 'static,
    V: ToNapiValue,
    F: Future<Output = Result<T, NodeError>> + Send + 'static,
    M: FnOnce(T) -> V + 'static,
{
    env.spawn_future_with_callback(async move { Ok(fut.await) }, move |env, result| {
        result.map(map).map_err(|e| e.into_napi(env))
    })
}

impl Pyratite {
    fn provider(&self) -> Result<Arc<EmbeddedProvider>, NodeError> {
        let open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        open.as_ref()
            .map(|open| Arc::clone(&open.provider))
            .ok_or_else(NodeError::closed)
    }

    fn router(&self) -> Result<axum::Router, NodeError> {
        let open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        open.as_ref()
            .map(|open| open.router.clone())
            .ok_or_else(NodeError::closed)
    }

    /// Forwards one trusted call: `call` gets the provider, its error
    /// becomes a coded JS error, `map` turns its output into the JS mirror.
    fn call<'env, T, V, F, Fut, M>(&self, env: &'env Env, call: F, map: M) -> napi::Result<PromiseRaw<'env, V>>
    where
        T: Send + 'static,
        V: ToNapiValue,
        F: FnOnce(Arc<EmbeddedProvider>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, pyratite::AuthError>> + Send + 'static,
        M: FnOnce(T) -> V + 'static,
    {
        let provider = self.provider();
        spawn(
            env,
            async move { Ok(call(provider?).await?) },
            map,
        )
    }
}

#[napi]
impl Pyratite {
    /// The session `token` names. A missing or malformed token is
    /// `invalid_token`.
    #[napi(ts_return_type = "Promise<Session>")]
    pub fn verify_session<'env>(
        &self,
        env: &'env Env,
        token: Option<String>,
    ) -> napi::Result<PromiseRaw<'env, Session>> {
        let token = token.as_deref().and_then(SessionToken::from_raw);
        self.call(env, move |p| async move { p.verify_session(token).await }, Session::from)
    }

    /// Validates a legacy browser session cookie.
    #[napi(ts_return_type = "Promise<Session>")]
    pub fn verify_browser_cookie<'env>(
        &self,
        env: &'env Env,
        token: String,
    ) -> napi::Result<PromiseRaw<'env, Session>> {
        let token = SessionToken::from_raw(&token);
        self.call(
            env,
            move |p| async move {
                p.verify_browser_cookie(token.ok_or(pyratite::AuthError::InvalidToken)?)
                    .await
            },
            Session::from,
        )
    }

    /// Resolves a browser credential to one of its accounts: `selector`, or
    /// the browser's current one.
    #[napi(ts_return_type = "Promise<BrowserSession>")]
    pub fn resolve_browser_session<'env>(
        &self,
        env: &'env Env,
        token: String,
        selector: Option<String>,
    ) -> napi::Result<PromiseRaw<'env, BrowserSession>> {
        let token = BrowserSessionToken::from_raw(&token);
        let selector = selector.map(|raw| {
            uuid::Uuid::parse_str(&raw).map_err(|_| types::validation("selector", "must be a UUID"))
        });
        self.call(
            env,
            move |p| async move {
                let token = token.ok_or(pyratite::AuthError::InvalidToken)?;
                p.resolve_browser_session(&token, selector.transpose()?).await
            },
            |(account_id, session)| BrowserSession {
                account_id: account_id.to_string(),
                session: session.into(),
            },
        )
    }

    #[napi(ts_return_type = "Promise<void>")]
    pub fn revoke_session<'env>(&self, env: &'env Env, token: String) -> napi::Result<PromiseRaw<'env, ()>> {
        let token = SessionToken::from_raw(&token);
        self.call(
            env,
            move |p| async move {
                p.revoke_session(&token.ok_or(pyratite::AuthError::InvalidToken)?)
                    .await
            },
            |()| (),
        )
    }

    /// Revokes every session of an identity; resolves with how many.
    #[napi(ts_return_type = "Promise<number>")]
    pub fn revoke_all_sessions<'env>(
        &self,
        env: &'env Env,
        identity_id: String,
    ) -> napi::Result<PromiseRaw<'env, f64>> {
        self.call(
            env,
            move |p| async move { p.revoke_all_sessions(types::identity_id(&identity_id)?).await },
            |count| count as f64,
        )
    }

    #[napi(ts_return_type = "Promise<Identity>")]
    pub fn identity<'env>(&self, env: &'env Env, id: String) -> napi::Result<PromiseRaw<'env, Identity>> {
        self.call(
            env,
            move |p| async move { p.identity(types::identity_id(&id)?).await },
            Identity::from,
        )
    }

    /// Looks an identity up by a bare name or `local@domain`.
    #[napi(ts_return_type = "Promise<Identity>")]
    pub fn identity_by_identifier<'env>(
        &self,
        env: &'env Env,
        identifier: String,
    ) -> napi::Result<PromiseRaw<'env, Identity>> {
        self.call(
            env,
            move |p| async move { p.identity_by_identifier(&identifier).await },
            Identity::from,
        )
    }

    #[napi(ts_return_type = "Promise<Identity>")]
    pub fn update_profile<'env>(
        &self,
        env: &'env Env,
        id: String,
        patch: ProfilePatch,
    ) -> napi::Result<PromiseRaw<'env, Identity>> {
        let patch = patch.into_pyratite();
        self.call(
            env,
            move |p| async move { p.update_profile(types::identity_id(&id)?, patch?).await },
            Identity::from,
        )
    }

    /// Creates an identity, with no session.
    #[napi(ts_return_type = "Promise<Identity>")]
    pub fn register<'env>(
        &self,
        env: &'env Env,
        request: RegisterRequest,
    ) -> napi::Result<PromiseRaw<'env, Identity>> {
        let request = request.into_pyratite();
        self.call(env, move |p| async move { p.register(request?).await }, Identity::from)
    }

    /// Creates an identity and a session for it, or neither.
    #[napi(ts_return_type = "Promise<IssuedSession>")]
    pub fn register_and_authenticate<'env>(
        &self,
        env: &'env Env,
        request: RegisterRequest,
    ) -> napi::Result<PromiseRaw<'env, IssuedSession>> {
        let request = request.into_pyratite();
        self.call(
            env,
            move |p| async move { p.register_and_authenticate(request?).await },
            IssuedSession::from,
        )
    }

    /// Signs in with a password. With TOTP on it rejects with
    /// `totp_required` and `pendingLogin`: complete it with
    /// `authenticateTotp`.
    #[napi(ts_return_type = "Promise<IssuedSession>")]
    pub fn authenticate_password<'env>(
        &self,
        env: &'env Env,
        identifier: String,
        password: String,
    ) -> napi::Result<PromiseRaw<'env, IssuedSession>> {
        // A weak password cannot match a stored one: it fails like a wrong
        // one rather than as a validation error that would reveal the rule.
        let password = types::password(password).map_err(|_| pyratite::AuthError::InvalidCredentials);
        self.call(
            env,
            move |p| async move { p.authenticate_password(&identifier, &password?).await },
            IssuedSession::from,
        )
    }

    /// Completes a login that `authenticatePassword` left pending, with a
    /// code from the user's authenticator.
    #[napi(ts_return_type = "Promise<IssuedSession>")]
    pub fn authenticate_totp<'env>(
        &self,
        env: &'env Env,
        login_token: String,
        code: String,
    ) -> napi::Result<PromiseRaw<'env, IssuedSession>> {
        let login = PendingLoginToken::from_raw(&login_token);
        self.call(
            env,
            move |p| async move {
                p.authenticate_totp(&login.ok_or(pyratite::AuthError::InvalidToken)?, &code)
                    .await
            },
            IssuedSession::from,
        )
    }

    /// Signs in through a verified external link, creating the identity
    /// from `seed` on first sight.
    #[napi(ts_return_type = "Promise<LinkAuth>")]
    pub fn authenticate_by_link<'env>(
        &self,
        env: &'env Env,
        provider: String,
        subject: String,
        seed: LinkSeed,
    ) -> napi::Result<PromiseRaw<'env, LinkAuth>> {
        let seed = pyratite::LinkSeed::from(seed);
        self.call(
            env,
            move |p| async move { p.authenticate_by_link(&provider, &subject, &seed).await },
            LinkAuth::from,
        )
    }

    #[napi(ts_return_type = "Promise<IdentityLink>")]
    pub fn link_identity<'env>(
        &self,
        env: &'env Env,
        identity_id: String,
        provider: String,
        subject: String,
        verified: bool,
    ) -> napi::Result<PromiseRaw<'env, IdentityLink>> {
        self.call(
            env,
            move |p| async move {
                p.link_identity(types::identity_id(&identity_id)?, &provider, &subject, verified)
                    .await
            },
            IdentityLink::from,
        )
    }

    #[napi(ts_return_type = "Promise<IdentityLink[]>")]
    pub fn identity_links<'env>(
        &self,
        env: &'env Env,
        identity_id: String,
    ) -> napi::Result<PromiseRaw<'env, Vec<IdentityLink>>> {
        self.call(
            env,
            move |p| async move { p.identity_links(types::identity_id(&identity_id)?).await },
            |links| links.into_iter().map(IdentityLink::from).collect(),
        )
    }

    #[napi(ts_return_type = "Promise<void>")]
    pub fn unlink_identity<'env>(
        &self,
        env: &'env Env,
        identity_id: String,
        provider: String,
        subject: String,
    ) -> napi::Result<PromiseRaw<'env, ()>> {
        self.call(
            env,
            move |p| async move {
                p.unlink_identity(types::identity_id(&identity_id)?, &provider, &subject)
                    .await
            },
            |()| (),
        )
    }

    /// One maintenance sweep now (session GC, flow expiry). The instance
    /// already sweeps on `maintenanceIntervalSeconds`.
    #[napi(ts_return_type = "Promise<void>")]
    pub fn run_maintenance<'env>(&self, env: &'env Env) -> napi::Result<PromiseRaw<'env, ()>> {
        self.call(env, |p| async move { p.run_maintenance().await }, |()| ())
    }

    /// Runs one HTTP request through the browser router (`/v1/...`) in
    /// memory. The body is buffered both ways.
    #[napi(ts_return_type = "Promise<HttpResponse>")]
    pub fn handle<'env>(&self, env: &'env Env, request: HttpRequest) -> napi::Result<PromiseRaw<'env, HttpResponse>> {
        let router = self.router();
        let request = http::into_http(request);
        spawn(
            env,
            async move { Ok(http::handle(router?, request?).await) },
            |response: HandledResponse| HttpResponse {
                status: response.status,
                headers: response.headers,
                body: Buffer::from(response.body),
            },
        )
    }

    /// Stops the maintenance sweep and releases the database pool. Calls
    /// already running finish; later ones reject with `closed`. Idempotent.
    #[napi]
    pub fn close(&self) {
        let open = self.open.lock().unwrap_or_else(|e| e.into_inner()).take();
        drop(open);
    }

    /// Whether `close()` has been called.
    #[napi(getter)]
    pub fn closed(&self) -> bool {
        self.open.lock().unwrap_or_else(|e| e.into_inner()).is_none()
    }
}

#[cfg(test)]
mod tests {
    //! The binding's Rust half, end to end against a real database: the
    //! config mapping opens a provider, and `handle()`'s request and
    //! response conversion runs through the real browser router.
    //!
    //! SQLite builds use a temporary file. PostgreSQL builds need
    //! `DATABASE_URL`, like the rest of the workspace's database tests, and
    //! are `#[ignore]`d without one.

    use super::*;
    use crate::config::{PyratiteConfig, map_config};
    use crate::http::{build_request, handle};

    struct TestDb {
        url: String,
        #[cfg(feature = "sqlite")]
        path: std::path::PathBuf,
    }

    impl TestDb {
        #[cfg(feature = "postgres")]
        fn new() -> Self {
            Self {
                url: std::env::var("DATABASE_URL").expect("DATABASE_URL must be set"),
            }
        }

        #[cfg(feature = "sqlite")]
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "pyratite-node-test-{}.db",
                uuid::Uuid::now_v7().simple()
            ));
            Self {
                url: format!("sqlite://{}", path.display()),
                path,
            }
        }
    }

    #[cfg(feature = "sqlite")]
    impl Drop for TestDb {
        fn drop(&mut self) {
            for suffix in ["", "-wal", "-shm"] {
                let mut path = self.path.clone().into_os_string();
                path.push(suffix);
                let _ = std::fs::remove_file(path);
            }
        }
    }

    const ORIGIN: &str = "http://localhost:5173";

    async fn open_dev(db: &TestDb) -> Open {
        open(
            map_config(PyratiteConfig {
                dev: Some(true),
                database_url: Some(db.url.clone()),
                origin: Some(ORIGIN.into()),
                ..Default::default()
            })
            .unwrap(),
        )
        .await
        .unwrap()
    }

    fn unique_name() -> String {
        format!("u{}", &uuid::Uuid::now_v7().simple().to_string()[20..])
    }

    async fn send(
        open: &Open,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
    ) -> crate::http::HandledResponse {
        let headers: Vec<Vec<String>> = headers
            .iter()
            .map(|(n, v)| vec![n.to_string(), v.to_string()])
            .collect();
        let request = build_request(method, url, &headers, Vec::new(), Some("::ffff:127.0.0.1")).unwrap();
        handle(open.router.clone(), request).await
    }

    fn header<'a>(response: &'a crate::http::HandledResponse, name: &str) -> Vec<&'a str> {
        response
            .headers
            .iter()
            .filter(|pair| pair[0] == name)
            .map(|pair| pair[1].as_str())
            .collect()
    }

    #[cfg_attr(feature = "postgres", ignore = "needs DATABASE_URL")]
    #[tokio::test]
    async fn handle_round_trips_through_the_browser_router() {
        let db = TestDb::new();
        let open = open_dev(&db).await;
        assert!(open.maintenance.is_some(), "the sweep starts with the instance");

        // A session minted through the trusted API...
        let name = unique_name();
        let issued = open
            .provider
            .register_and_authenticate(pyratite::RegisterRequest {
                identifier: name.clone(),
                password: types::password("correct horse battery".into()).unwrap(),
                display_name: "Node Test".into(),
            })
            .await
            .unwrap();
        let cookie = format!("pyratite_session={}", issued.token.expose_secret());

        // ...is the browser's session through the router.
        let whoami = send(
            &open,
            "GET",
            "http://localhost:5173/v1/whoami",
            &[("cookie", &cookie), ("origin", ORIGIN)],
        )
        .await;
        assert_eq!(whoami.status, 200, "{}", String::from_utf8_lossy(&whoami.body));
        let body: serde_json::Value = serde_json::from_slice(&whoami.body).unwrap();
        assert_eq!(body["identity"]["username"], name.as_str());
        assert_eq!(header(&whoami, "access-control-allow-origin"), vec![ORIGIN]);
        assert_eq!(header(&whoami, "cache-control"), vec!["no-store"]);

        // No cookie, no session: the router's own error body.
        let anonymous = send(&open, "GET", "/v1/whoami", &[]).await;
        assert_eq!(anonymous.status, 401);
        let body: serde_json::Value = serde_json::from_slice(&anonymous.body).unwrap();
        assert_eq!(body["error"], "invalid_token");

        // The perimeter stays in Rust: a state change without the CSRF
        // header is refused...
        let forged = send(&open, "POST", "/v1/logout-all", &[("cookie", &cookie)]).await;
        assert_eq!(forged.status, 401);
        assert!(open.provider.verify_session(Some(issued.token.clone())).await.is_ok());

        // ...and with it, both cookies are cleared under their current and
        // Surge names, each in its own Set-Cookie, and the session is gone.
        let logout = send(
            &open,
            "POST",
            "/v1/logout-all",
            &[("cookie", &cookie), ("x-pyratite-csrf", "1")],
        )
        .await;
        assert_eq!(logout.status, 204);
        assert_eq!(header(&logout, "set-cookie").len(), 4, "{:?}", logout.headers);
        assert!(matches!(
            open.provider.verify_session(Some(issued.token.clone())).await,
            Err(pyratite::AuthError::InvalidToken | pyratite::AuthError::SessionExpired)
        ));
    }

    #[cfg_attr(feature = "postgres", ignore = "needs DATABASE_URL")]
    #[tokio::test]
    async fn the_dev_router_starts_flows_inline_for_the_configured_origin() {
        let db = TestDb::new();
        let open = open_dev(&db).await;
        let login = send(
            &open,
            "GET",
            "/v1/login?return_to=http%3A%2F%2Flocalhost%3A5173%2F",
            &[("accept", "application/json")],
        )
        .await;
        assert_eq!(login.status, 200, "{}", String::from_utf8_lossy(&login.body));
        let body: serde_json::Value = serde_json::from_slice(&login.body).unwrap();
        assert!(body["flow_id"].as_str().is_some_and(|id| id.starts_with("aeg_f_")), "{body}");
    }

    #[cfg_attr(feature = "postgres", ignore = "needs DATABASE_URL")]
    #[tokio::test]
    async fn trusted_errors_reach_js_with_their_codes() {
        let db = TestDb::new();
        let open = open_dev(&db).await;
        let wrong = open
            .provider
            .authenticate_password(
                &unique_name(),
                &types::password("correct horse battery".into()).unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(NodeError::from(wrong).code, "invalid_credentials");
    }

    #[cfg_attr(feature = "postgres", ignore = "needs DATABASE_URL")]
    #[tokio::test]
    async fn closing_stops_the_sweep_and_refuses_later_calls() {
        let db = TestDb::new();
        let instance = Pyratite {
            open: Arc::new(Mutex::new(Some(open_dev(&db).await))),
        };
        let sweep = instance
            .open
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .maintenance
            .as_ref()
            .unwrap()
            .abort_handle();
        assert!(!instance.closed());

        instance.close();
        tokio::task::yield_now().await;
        assert!(instance.closed());
        assert!(sweep.is_finished());
        assert_eq!(instance.provider().err(), Some(NodeError::closed()));
        assert!(instance.router().is_err());
        instance.close();
    }

    #[test]
    fn malformed_requests_are_rejected_before_the_router() {
        let ok = |headers: &[Vec<String>]| build_request("GET", "/v1/whoami", headers, Vec::new(), None);
        assert!(ok(&[]).is_ok());
        assert_eq!(
            ok(&[vec!["only-a-name".into()]]).unwrap_err().code,
            "invalid_request"
        );
        assert!(build_request("G E T", "/", &[], Vec::new(), None).is_err());
        assert!(build_request("GET", "/", &[], Vec::new(), Some("not-an-ip")).is_err());
        let request = build_request("GET", "/", &[], Vec::new(), Some("::ffff:10.0.0.7")).unwrap();
        let info = request
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .unwrap();
        assert_eq!(info.0.ip().to_string(), "10.0.0.7");
    }
}
