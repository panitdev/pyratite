//! The browser perimeter for `RemoteProvider`: a reverse proxy onto the
//! remote pyratite-server's own perimeter.
//!
//! The perimeter's policy (rate limits, flow state, CSRF) lives upstream,
//! where the database is. That makes this proxy part of upstream's trust
//! boundary rather than an anonymous client of it: it authenticates with a
//! service token and states the end user's address, so upstream can key
//! rate limits on the actual user instead of on this service. See
//! `trusted_proxy` for the receiving half.

use std::net::SocketAddr;
use std::sync::{Arc, Once};

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use reqwest::Client;
use secrecy::{ExposeSecret, SecretString};
use tracing::warn;
use url::Url;

use super::cors;
use super::trusted_proxy::{CLIENT_IP_HEADER, SERVICE_TOKEN_HEADER};

/// Request headers passed through to upstream. An allowlist rather than a
/// denylist: anything the embedding application adds for its own purposes
/// is not upstream's business.
const FORWARDED_REQUEST_HEADERS: &[&str] = &[
    "content-type",
    "accept",
    "origin",
    "x-pyratite-csrf",
    crate::extract::ACCOUNT_HEADER,
];

/// Only Pyratite's own cookies cross the boundary — the embedding
/// application's session, analytics, and consent cookies are none of
/// upstream's business, and the browser sends the whole jar regardless.
const FORWARDED_COOKIES: &[&str] = &["pyratite_session", crate::extract::BROWSER_COOKIE];

/// Response headers dropped on the way back: hop-by-hop metadata that
/// described the upstream connection, not this one. `content-length` is
/// recomputed by axum from the body we actually emit.
const HOP_BY_HOP_RESPONSE_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

const MAX_BODY_BYTES: usize = 1024 * 1024;

fn is_cors_header(name: &axum::http::HeaderName) -> bool {
    name == axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN
        || name == axum::http::header::ACCESS_CONTROL_ALLOW_CREDENTIALS
        || name == axum::http::header::ACCESS_CONTROL_ALLOW_METHODS
        || name == axum::http::header::ACCESS_CONTROL_ALLOW_HEADERS
        || name == axum::http::header::ACCESS_CONTROL_EXPOSE_HEADERS
        || name == axum::http::header::ACCESS_CONTROL_MAX_AGE
}

pub(crate) struct ProxyConfig {
    pub upstream_base_url: Url,
    pub cookie_domain: String,
    pub auth_ui_origin: String,
    pub session_cors_origins: Vec<String>,
    pub browser_public_origin: Option<String>,
    pub service_token: SecretString,
    pub client: Client,
}

pub(crate) fn proxy_browser_router(config: ProxyConfig) -> Router {
    let auth_ui_origin = config.auth_ui_origin.clone();
    let session_cors_origins = config.session_cors_origins.clone();

    let state = Arc::new(config);

    // Routes carry their `/v1` prefix literally instead of being nested
    // under it. Nesting strips the prefix from the request URI, and the
    // handler needs the path exactly as upstream expects to receive it.
    let credential_entry = Router::new()
        .route("/v1/login", get(proxy_handler))
        .route("/v1/registration", get(proxy_handler))
        .route("/v1/flows/{id}", get(proxy_handler))
        .route("/v1/flows/{id}/identify", post(proxy_handler))
        .route("/v1/flows/{id}/password", post(proxy_handler))
        .route("/v1/flows/{id}/totp", post(proxy_handler))
        .route("/v1/flows/{id}/passphrase", post(proxy_handler))
        .route("/v1/flows/{id}/recover", post(proxy_handler))
        .route("/v1/flows/{id}/register", post(proxy_handler))
        .layer(cors::narrow(&auth_ui_origin))
        .with_state(Arc::clone(&state));

    let session_cors = if session_cors_origins.is_empty() {
        cors::narrow(&auth_ui_origin)
    } else {
        cors::union(&session_cors_origins)
    };

    let accounts = Router::new()
        .route("/v1/accounts", get(proxy_handler).options(proxy_handler))
        .with_state(Arc::clone(&state));
    let session_management = Router::new()
        .route("/v1/whoami", get(proxy_handler))
        .route("/v1/logout", post(proxy_handler))
        .route("/v1/logout-all", post(proxy_handler))
        .route("/v1/accounts/default", axum::routing::put(proxy_handler))
        .route("/v1/accounts/{account_id}", delete(proxy_handler))
        .route("/v1/factors", get(proxy_handler))
        .route("/v1/factors/totp/enroll", post(proxy_handler))
        .route("/v1/factors/totp/confirm", post(proxy_handler))
        .route("/v1/factors/totp", delete(proxy_handler))
        .route(
            "/v1/factors/passphrase",
            post(proxy_handler).delete(proxy_handler),
        )
        .route("/v1/factors/passphrase/confirm", post(proxy_handler))
        .route("/v1/account/password", post(proxy_handler))
        .layer(cors::account_scoped(session_cors))
        .with_state(state);

    Router::new()
        .merge(accounts)
        .merge(credential_entry)
        .merge(session_management)
        .layer(axum::middleware::map_response(super::no_store))
        .layer(axum::middleware::from_fn(crate::surge::compat))
}

async fn proxy_handler(
    State(config): State<Arc<ProxyConfig>>,
    method: Method,
    // Deliberately the post-nesting URI, not `OriginalUri`: when the
    // application mounts this router under a prefix of its own
    // (`.nest("/api/pyratite", ..)`), that prefix is local addressing.
    // Upstream serves `/v1/...` and would 404 on `/api/pyratite/v1/...`.
    uri: Uri,
    PeerIp(peer_ip): PeerIp,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");

    let Some(upstream_url) = upstream_url(&config.upstream_base_url, path_and_query) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    let Ok(upstream_method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut upstream_req = config.client.request(upstream_method, upstream_url.clone());

    let listing = uri.path() == "/v1/accounts";
    if listing {
        let Some(origin) =
            cors::list_origin(&headers, &uri, config.browser_public_origin.as_deref())
        else {
            return StatusCode::FORBIDDEN.into_response();
        };
        upstream_req = upstream_req.header(http::header::ORIGIN, origin);
    }
    for name in FORWARDED_REQUEST_HEADERS {
        if listing && *name == "origin" {
            continue;
        }
        for value in headers.get_all(*name) {
            upstream_req = upstream_req.header(*name, value);
        }
    }

    for cookie in headers.get_all(axum::http::header::COOKIE) {
        let Ok(value) = cookie.to_str() else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        if let Some(cookies) = pyratite_cookies(value) {
            upstream_req = upstream_req.header(axum::http::header::COOKIE, cookies);
        }
    }

    // Proves to upstream that the `X-Pyratite-Client-Ip` below is a
    // statement it may trust. Note that neither header is forwarded from
    // the incoming request — a browser cannot smuggle either one through.
    upstream_req = upstream_req.header(SERVICE_TOKEN_HEADER, config.service_token.expose_secret());

    match peer_ip {
        Some(ip) => {
            upstream_req = upstream_req.header(CLIENT_IP_HEADER, ip.to_string());
        }
        // Without it, upstream keys every one of this service's users on
        // this service's own address, and one user's failed logins lock
        // out the rest. Serve with `into_make_service_with_connect_info`.
        None => warn_missing_connect_info(),
    }

    let body_bytes = match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    if !body_bytes.is_empty() {
        upstream_req = upstream_req.body(body_bytes);
    }

    let upstream_resp = match upstream_req.send().await {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, url = %upstream_url, "pyratite browser proxy request failed");
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };

    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);

    let mut response_headers = HeaderMap::new();
    for (name, value) in upstream_resp.headers() {
        // This hop has its own CORS zones, applied as a layer around this
        // handler; upstream's would collide with them.
        if !listing && is_cors_header(name) {
            continue;
        }
        if HOP_BY_HOP_RESPONSE_HEADERS.contains(&name.as_str()) {
            continue;
        }
        if name == axum::http::header::SET_COOKIE {
            if let Ok(s) = value.to_str() {
                let rewritten = rewrite_cookie_domain(s, &config.cookie_domain);
                if let Ok(v) = HeaderValue::from_str(&rewritten) {
                    response_headers.append(name.clone(), v);
                }
            }
            continue;
        }
        response_headers.append(name.clone(), value.clone());
    }

    let resp_body = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
    };

    (status, response_headers, resp_body).into_response()
}

/// The upstream URL for a request path: the base URL with the path appended
/// exactly as it was received. `None` when the path has a segment that
/// [`is_plain_segment`] refuses, or when URL parsing would rewrite it.
fn upstream_url(base: &Url, path_and_query: &str) -> Option<Url> {
    let path = path_and_query.split('?').next().unwrap_or_default();
    if !path.strip_prefix('/')?.split('/').all(is_plain_segment) {
        return None;
    }

    let url = Url::parse(&format!(
        "{}{path_and_query}",
        base.as_str().trim_end_matches('/')
    ))
    .ok()?;
    let expected_path = format!("{}{path}", base.path().trim_end_matches('/'));
    (url.origin() == base.origin() && url.path() == expected_path).then_some(url)
}

/// Whether every server reads this path segment as the same single name.
///
/// Percent-encoding is fine, except where decoding it would give a separator,
/// a dot segment, a control character, or another percent sign (and so a
/// second round of decoding). No proxied route takes a value that needs any
/// of these: flow ids are `aeg_f_` and base62, account ids are UUIDs.
fn is_plain_segment(segment: &str) -> bool {
    let mut decoded = Vec::with_capacity(segment.len());
    let mut bytes = segment.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            decoded.push(byte);
            continue;
        }
        let mut digit = || bytes.next().and_then(|b| char::from(b).to_digit(16));
        let (Some(high), Some(low)) = (digit(), digit()) else {
            return false;
        };
        match (high * 16 + low) as u8 {
            b'%' => return false,
            byte => decoded.push(byte),
        }
    }
    // Not UTF-8 includes the overlong encodings of `.` and `/`.
    let Ok(decoded) = std::str::from_utf8(&decoded) else {
        return false;
    };
    // Some servers drop `;parameters` before they resolve dot segments.
    let name = decoded.split(';').next().unwrap_or_default();
    !matches!(name, "" | "." | "..")
        && !decoded.contains(|c: char| matches!(c, '/' | '\\') || c.is_control())
}

/// The browser's address, when the server was bound with
/// `into_make_service_with_connect_info`. Never fails the request when it
/// wasn't — the proxy still works, it just cannot tell upstream who the
/// user is.
struct PeerIp(Option<std::net::IpAddr>);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for PeerIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(addr)| addr.ip()),
        ))
    }
}

fn warn_missing_connect_info() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        warn!(
            "pyratite browser proxy cannot see the client address: the server was not \
             bound with `into_make_service_with_connect_info::<SocketAddr>()`. Upstream \
             will rate-limit every user of this service under one bucket."
        );
    });
}

/// Narrows a `Cookie` header to Pyratite's own cookies. `None` when none are
/// present, so the header is dropped entirely rather than sent empty.
fn pyratite_cookies(cookie_header: &str) -> Option<String> {
    let kept: Vec<&str> = cookie_header
        .split(';')
        .map(str::trim)
        .filter(|pair| {
            let name = pair.split('=').next().unwrap_or_default().trim();
            FORWARDED_COOKIES.contains(&name)
        })
        .collect();

    if kept.is_empty() {
        None
    } else {
        Some(kept.join("; "))
    }
}

/// Re-scopes an upstream `Set-Cookie` onto the domain this proxy serves.
///
/// A cookie upstream left host-only stays host-only: it is already scoped
/// to this host once it arrives here, and adding a `Domain` would widen it
/// to every subdomain of `local_domain`. An empty `local_domain` makes every
/// cookie host-only, dropping upstream's `Domain`.
fn rewrite_cookie_domain(set_cookie: &str, local_domain: &str) -> String {
    let mut result = String::with_capacity(set_cookie.len() + local_domain.len());

    for part in set_cookie.split(';') {
        let is_domain = part.trim().to_ascii_lowercase().starts_with("domain=");
        if is_domain && local_domain.is_empty() {
            continue;
        }
        if !result.is_empty() {
            result.push(';');
        }
        if is_domain {
            result.push_str(&format!(" Domain={local_domain}"));
        } else {
            result.push_str(part);
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_domain_present() {
        let input = "pyratite_session=abc123; Domain=auth.example.com; Path=/; HttpOnly";
        let result = rewrite_cookie_domain(input, "app.example.com");
        assert!(result.contains("Domain=app.example.com"));
        assert!(!result.contains("auth.example.com"));
    }

    #[test]
    fn an_empty_local_domain_makes_cookies_host_only() {
        let input = "pyratite_session=abc; Domain=.panit.dev; Path=/; HttpOnly";
        assert_eq!(
            rewrite_cookie_domain(input, ""),
            "pyratite_session=abc; Path=/; HttpOnly"
        );
    }

    #[test]
    fn host_only_cookie_stays_host_only() {
        let input = "pyratite_session=abc123; Path=/; HttpOnly";
        let result = rewrite_cookie_domain(input, "app.example.com");
        assert_eq!(result, input);
    }

    #[test]
    fn cookie_jar_narrowed_to_pyratite_cookies() {
        let jar = "app_session=secret; pyratite_session=abc123; _ga=GA1.2.3";
        assert_eq!(pyratite_cookies(jar).as_deref(), Some("pyratite_session=abc123"));
    }

    #[test]
    fn cookie_header_dropped_when_no_pyratite_cookies() {
        assert!(pyratite_cookies("app_session=secret; _ga=GA1.2.3").is_none());
    }

    /// What upstream actually received, captured by a stand-in server.
    #[derive(Clone, Default)]
    struct Captured {
        path: String,
        headers: HeaderMap,
    }

    /// A stand-in pyratite-server that records one request and returns 204.
    async fn spawn_upstream() -> (Url, Arc<std::sync::Mutex<Captured>>) {
        let captured = Arc::new(std::sync::Mutex::new(Captured::default()));
        let sink = Arc::clone(&captured);

        let app = Router::new().fallback(move |uri: Uri, headers: HeaderMap| {
            let sink = Arc::clone(&sink);
            async move {
                *sink.lock().unwrap() = Captured {
                    path: uri
                        .path_and_query()
                        .map(|p| p.to_string())
                        .unwrap_or_default(),
                    headers,
                };
                (
                    StatusCode::NO_CONTENT,
                    [(crate::extract::ACCOUNT_HEADER, "selected")],
                )
            }
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        (Url::parse(&format!("http://{addr}")).unwrap(), captured)
    }

    fn test_router(upstream: Url) -> Router {
        proxy_browser_router(ProxyConfig {
            upstream_base_url: upstream,
            cookie_domain: "app.example.com".into(),
            browser_public_origin: None,
            auth_ui_origin: "https://app.example.com".into(),
            session_cors_origins: vec![],
            service_token: SecretString::from("aeg_svc_test"),
            client: Client::new(),
        })
    }

    #[test]
    fn upstream_urls_keep_the_base_and_the_request_as_received() {
        for (base, prefix) in [
            ("http://up.example", "http://up.example"),
            ("http://up.example/", "http://up.example"),
            ("https://up.example:8443/auth", "https://up.example:8443/auth"),
            ("https://up.example/a%2Fb/auth/", "https://up.example/a%2Fb/auth"),
            ("http://[::1]:3000/auth", "http://[::1]:3000/auth"),
        ] {
            let base = Url::parse(base).unwrap();
            for request in [
                "/v1/whoami",
                "/v1/login?",
                "/v1/flows/aeg_f_0aZ9",
                "/v1/flows/aeg%5Ff%5f0aZ9/identify",
                "/v1/flows/a..b",
                "/v1/flows/...",
                "/v1/flows/.a",
                "/v1/flows/%ED%95%9C%20%3F%23",
                "/v1/flows/https%3A",
                "/v1/accounts/00000000-0000-0000-0000-000000000001",
                "/v1/login?return_to=https%3A%2F%2Fapp.example%2F..%2Fa%5Cb%252F&x=/../\\&&y",
            ] {
                assert_eq!(
                    upstream_url(&base, request).unwrap().as_str(),
                    format!("{prefix}{request}")
                );
            }
        }
    }

    #[test]
    fn upstream_urls_need_plain_path_segments() {
        for base in ["http://up.example", "http://up.example/auth/"] {
            let base = Url::parse(base).unwrap();
            for segment in [
                "", ".", "..", "%2e", "%2E%2e", ".%2E", "%2e.", "..;", "..;a=b", "%2e%2e%3Bx", ";x",
                "\\", "..\\..\\x", "a\\b", "%5c", "%5C..", "a%2fb", "..%2Fx", "%2f",
                "%252e%252e", "%252f", "%255C", "%25", "a%25b", "%c0%ae%c0%ae", "%c0%af", "%ff",
                ".%09.", ".\t.", "%00", "a%0d%0ab", "%7f", "%", "%2", "%zz", "%+2", "a\"b", "a{b",
                "a b", "한",
            ] {
                for request in [
                    format!("/v1/flows/{segment}"),
                    format!("/v1/flows/{segment}/identify"),
                    format!("/v1/flows/{segment}?a=b"),
                ] {
                    assert!(upstream_url(&base, &request).is_none(), "{request}");
                }
            }
            for request in ["", "v1/whoami", "@other.example/v1", ":81/v1", "//other.example/v1"] {
                assert!(upstream_url(&base, request).is_none(), "{request}");
            }
        }
    }

    /// The application's own mount prefix is local addressing. Upstream
    /// serves `/v1/...` and 404s on anything else, so the prefix must not
    /// survive the hop.
    #[tokio::test]
    async fn mount_prefix_is_not_forwarded_upstream() {
        use tower::ServiceExt;

        let (upstream, captured) = spawn_upstream().await;
        let app = Router::new().nest("/api/pyratite", test_router(upstream));

        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/pyratite/v1/login?return_to=https://app.example.com/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(response.headers()[http::header::CACHE_CONTROL], "no-store");
        assert_eq!(
            captured.lock().unwrap().path,
            "/v1/login?return_to=https://app.example.com/"
        );
    }

    /// Both on its own and under a mount prefix, a path that is not plain is
    /// answered here, whatever route it matched.
    #[tokio::test]
    async fn only_plain_paths_are_forwarded() {
        use tower::ServiceExt;

        let (mut upstream, captured) = spawn_upstream().await;
        upstream.set_path("/auth");
        let app = test_router(upstream.clone())
            .merge(Router::new().nest("/api/pyratite", test_router(upstream)));

        for prefix in ["", "/api/pyratite"] {
            for (method, path) in [
                ("GET", "/v1/flows/..\\..\\..\\other"),
                ("GET", "/v1/flows/%2e%2E"),
                ("GET", "/v1/flows/..%5cother"),
                ("GET", "/v1/flows/%252e%252e%252fother"),
                ("POST", "/v1/flows/../identify"),
                ("POST", "/v1/flows/..\\..\\other/password"),
                ("DELETE", "/v1/accounts/..%2F..%2Fother"),
            ] {
                let request = axum::http::Request::builder()
                    .method(method)
                    .uri(format!("{prefix}{path}"))
                    .body(Body::empty())
                    .unwrap();
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{prefix}{path}");
                assert_eq!(captured.lock().unwrap().path, "", "{prefix}{path}");
            }
        }

        let request = axum::http::Request::builder()
            .uri("/api/pyratite/v1/flows/aeg%5Ff_1?x=%2F..%5C")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            captured.lock().unwrap().path,
            "/auth/v1/flows/aeg%5Ff_1?x=%2F..%5C"
        );
    }

    #[tokio::test]
    async fn account_listing_forwards_only_web_origins() {
        use tower::ServiceExt;

        let (upstream, captured) = spawn_upstream().await;
        let app = test_router(upstream);
        let nested = format!("{}https://app.example.com/", "blob:".repeat(13_000));

        for (origin, status) in [
            (nested.as_str(), StatusCode::FORBIDDEN),
            ("https://app.example.com", StatusCode::NO_CONTENT),
        ] {
            let request = axum::http::Request::builder()
                .uri("/v1/accounts")
                .header("origin", origin)
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), status);
            let reached = captured.lock().unwrap().path == "/v1/accounts";
            assert_eq!(reached, status == StatusCode::NO_CONTENT);
        }
    }

    #[tokio::test]
    async fn mounted_at_root_forwards_v1_unchanged() {
        use tower::ServiceExt;

        let (upstream, captured) = spawn_upstream().await;

        let response = test_router(upstream)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/whoami")
                    .header("origin", "https://app.example.com")
                    .header(crate::extract::ACCOUNT_HEADER, "selected")
                    .header("cookie", "pyratite_browser=browser; pyratite_private=local")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            response.headers()[crate::extract::ACCOUNT_HEADER],
            "selected"
        );
        assert_eq!(
            response.headers()[http::header::ACCESS_CONTROL_EXPOSE_HEADERS],
            "x-pyratite-account,x-surge-account"
        );
        let received = captured.lock().unwrap();
        assert_eq!(received.path, "/v1/whoami");
        assert_eq!(received.headers[crate::extract::ACCOUNT_HEADER], "selected");
        assert_eq!(
            received.headers[http::header::COOKIE],
            "pyratite_browser=browser"
        );
    }

    /// Registration metadata is credential-entry: forwarded unchanged and
    /// answered under the auth UI's narrow CORS zone.
    #[tokio::test]
    async fn registration_is_forwarded_upstream() {
        use tower::ServiceExt;

        let (upstream, captured) = spawn_upstream().await;

        let response = test_router(upstream)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/registration")
                    .header("origin", "https://app.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            response.headers()[http::header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example.com"
        );
        assert_eq!(captured.lock().unwrap().path, "/v1/registration");
    }

    /// Upstream keys rate limits on the address this header states, so a
    /// browser must not be able to supply either half of the claim.
    #[tokio::test]
    async fn proxy_authenticates_and_ignores_browser_supplied_claims() {
        use tower::ServiceExt;

        let (upstream, captured) = spawn_upstream().await;

        test_router(upstream)
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/whoami")
                    .header(CLIENT_IP_HEADER, "9.9.9.9")
                    .header(SERVICE_TOKEN_HEADER, "aeg_svc_forged")
                    .header(axum::http::header::COOKIE, "app_sess=x; pyratite_session=abc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        let captured = captured.lock().unwrap();
        assert_eq!(
            captured.headers.get(SERVICE_TOKEN_HEADER).unwrap(),
            "aeg_svc_test"
        );
        // No ConnectInfo in a `oneshot` request, so no address is stated —
        // and the browser's own claim is not passed off as one.
        assert!(captured.headers.get(CLIENT_IP_HEADER).is_none());
        assert_eq!(
            captured.headers.get(axum::http::header::COOKIE).unwrap(),
            "pyratite_session=abc"
        );
    }

    /// `GET /v1/login` is answered by upstream with a redirect to the auth UI,
    /// and that redirect is for the *browser* to follow — it carries the flow id,
    /// and the auth UI must load under its own origin to resolve its assets.
    ///
    /// Built through `RemoteProvider` rather than `test_router` on purpose: the
    /// redirect policy lives on the client the provider constructs, so a router
    /// handed a test-local `Client::new()` would pass this while production
    /// silently followed the hop and served the auth UI's HTML as a 200.
    #[tokio::test]
    async fn upstream_redirect_reaches_the_browser() {
        use tower::ServiceExt;

        let app = Router::new().route(
            "/v1/login",
            get(|| async {
                (
                    StatusCode::SEE_OTHER,
                    [(
                        axum::http::header::LOCATION,
                        "https://auth.example.com/login?flow=aeg_f_test",
                    )],
                )
                    .into_response()
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let provider = std::sync::Arc::new(
            crate::remote::RemoteProvider::new(crate::RemoteConfig {
                base_url: Url::parse(&format!("http://{addr}")).unwrap(),
                service_token: SecretString::from("aeg_svc_test"),
                cache_ttl: std::time::Duration::from_secs(30),
                cache_max_entries: 10,
                timeout: std::time::Duration::from_secs(5),
            })
            .unwrap(),
        );

        let response = crate::traits::AuthProvider::browser_router(
            provider,
            crate::router::BrowserRouterConfig {
                cookie_domain: "app.example.com".into(),
                session_ttl: std::time::Duration::from_secs(3600),
                browser_public_origin: None,
                auth_ui_origin: "https://auth.example.com".into(),
                session_cors_origins: vec!["https://app.example.com".into()],
                rate_limiter: None,
                return_origins: None,
                bare_identifier_directory: None,
                factor_policy: None,
                allow_inline: None,
                multi_account: false,
                #[cfg(feature = "oauth-as")]
                oauth_as: None,
                maintenance_interval: None,
            },
        )
        .oneshot(
            axum::http::Request::builder()
                .uri("/v1/login?return_to=https://app.example.com/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::LOCATION)
                .unwrap(),
            "https://auth.example.com/login?flow=aeg_f_test"
        );
    }
}
