//! The resource-server half, end to end (internal/oauth-as.md §6).
//!
//! Everything else in this suite drives the authorization server in-process
//! with `oneshot`. This one cannot: `pyratite::resource` discovers the JWKS URI
//! over HTTP from the AS metadata document, so the AS has to be listening on
//! a real socket. That discovery path — metadata, then JWKS, then offline
//! verification — is exactly what would break silently in production, so it
//! is worth the port.

mod oauth_support;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use oauth_support::*;
use secrecy::SecretString;
use serde_json::json;
use pyratite::resource::{AccessToken, ResourceServer, ResourceServerConfig, ScopeGuard};
use pyratite::{EmbeddedConfig, EmbeddedProvider};
use pyratite_server::config::{OauthAsSettings, ServerConfig};
use tower::ServiceExt;

/// Stands the AS up on a real loopback port and returns (issuer, app, engine,
/// resource_uri, suffix, the SQLite file to keep alive).
async fn listening_as() -> (
    String,
    Arc<pyratite_engine::Engine>,
    axum::Router,
    String,
    u32,
    Option<test_db::TestDb>,
) {
    let (database_url, temp_db) = test_db::shared();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");

    let embedded = Arc::new(
        EmbeddedProvider::new(EmbeddedConfig {
            database_url: SecretString::from(database_url),
            pepper: SecretString::from(TEST_PEPPER.to_string()),
            session_ttl: Duration::from_secs(3600),
            bare_identifier_directory: None,
            dev: false,
        })
        .await
        .unwrap(),
    );
    let engine = embedded.engine();
    let suffix = rand_suffix();

    let token = pyratite_engine::types::ServiceToken::generate();
    engine
        .create_service(
            &format!("rs-svc-{suffix}"),
            token.hash(),
            vec!["introspect".to_string()],
            vec![issuer.clone()],
        )
        .await
        .unwrap();
    let service_id = engine
        .list_services()
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.name == format!("rs-svc-{suffix}"))
        .unwrap()
        .id;

    let resource_uri = format!("https://rs.oauth.test/mcp-{suffix}");
    engine
        .create_oauth_resource(
            &resource_uri,
            service_id,
            vec!["mcp:read".to_string(), "mcp:write".to_string()],
            json!({}),
        )
        .await
        .unwrap();

    let config = Arc::new(ServerConfig {
        database_url: SecretString::from(String::new()),
        pepper: SecretString::from(String::new()),
        // Loopback, which is the one case where a plaintext issuer is
        // legitimate — nothing leaves the machine.
        bind_addr: "127.0.0.1:0".to_string(),
        cookie_domain: "oauth.test".to_string(),
        auth_ui_origin: AUTH_UI_ORIGIN.to_string(),
        session_ttl_hours: 1,
        bare_identifier_directory: None,
        factor_policy: pyratite::router::FactorPolicy::None,
        browser_public_origin: None,
        trusted_proxies: Default::default(),
        session_cors_origins: vec![],
        allow_served_inline: true,
        multi_account: false,
        oauth_as: Some(OauthAsSettings {
            issuer: issuer.clone(),
            access_ttl: Duration::from_secs(600),
            refresh_ttl: Duration::from_secs(30 * 86_400),
            key_rotation: Duration::from_secs(90 * 86_400),
            allow_dynamic_registration: false,
            require_resource: true,
            default_resource: None,
            dcr_ttl: Duration::from_secs(30 * 86_400),
            enable_oidc: true,
            cimd_fetcher: None,
        }),
        dev: false,
    });

    let app = pyratite_server::api::router(embedded, config).await.unwrap();

    let served = app.clone();
    tokio::spawn(async move {
        axum::serve(listener, served).await.unwrap();
    });

    (issuer, engine, app, resource_uri, suffix, temp_db)
}

/// Mints an access token through the full authorize + token round trip.
async fn mint_access_token(
    app: &axum::Router,
    engine: &Arc<pyratite_engine::Engine>,
    resource_uri: &str,
    suffix: u32,
    scope: &str,
) -> String {
    let h = Harness {
        app: app.clone(),
        engine: Arc::clone(engine),
        service_token: String::new(),
        resource_uri: resource_uri.to_string(),
        registration_id: engine
            .get_oauth_resource(resource_uri)
            .await
            .unwrap()
            .registration_id,
        suffix,
        database_url: String::new(),
        temp_db: None,
    };

    let username = format!("oauth-user-{suffix}");
    let password = "correct horse battery staple";
    let identity = engine
        .create_identity(engine.list_directories().await.unwrap()[0].id, &pyratite_engine::Username::new(&username).unwrap(), &username)
        .await
        .unwrap();
    engine
        .set_password(
            identity.id,
            &pyratite_engine::Password::new(SecretString::from(password.to_string())).unwrap(),
        )
        .await
        .unwrap();
    let session = engine
        .mint_session(identity.id, pyratite_engine::AuthMethod::Password)
        .await
        .unwrap()
        .token
        .expose_secret()
        .to_string();

    let client_id = h.client(true).await;
    let pkce = Pkce::generate();
    let uri = h.authorize_uri(&client_id, &pkce, Some(resource_uri), Some(scope));
    let target = location(&h.get(&uri, Some(&session)).await);
    let code = query_param(&target, "code").expect("no code");

    let tokens = body_json(
        h.post_form(
            "/oauth2/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", CLIENT_REDIRECT),
                ("client_id", &client_id),
                ("code_verifier", &pkce.verifier),
            ],
        )
        .await,
    )
    .await;

    tokens["access_token"]
        .as_str()
        .expect("no access token")
        .to_string()
}

fn resource_app(server: &Arc<ResourceServer>) -> Router {
    // The guard covers the protected route only. The metadata document is
    // fetched by a client that does not have a token yet — gating it would
    // make the resource undiscoverable.
    let protected = Router::new()
        .route(
            "/mcp",
            get(|AccessToken(claims): AccessToken| async move {
                axum::Json(json!({ "sub": claims.sub, "scope": claims.scope }))
            }),
        )
        .layer(axum::middleware::from_fn_with_state(
            ScopeGuard::new(server, ["mcp:read"]),
            pyratite::resource::require_scope,
        ));

    Router::new().merge(server.router()).merge(protected)
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn a_resource_server_verifies_a_real_token_offline() {
    let (issuer, engine, app, resource_uri, suffix, _db) = listening_as().await;
    let access = mint_access_token(&app, &engine, &resource_uri, suffix, "mcp:read").await;

    let server = ResourceServer::new(ResourceServerConfig {
        issuer: issuer.clone(),
        resource_uri: resource_uri.clone(),
        required_scopes: vec![],
        jwks_cache_ttl: Duration::from_secs(60),
    })
    .unwrap();
    let rs = resource_app(&server);

    // The metadata document points an MCP client at the authorization server.
    let resp = rs
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri(server.metadata_path())
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let metadata = body_json(resp).await;
    assert_eq!(metadata["resource"], resource_uri);
    assert_eq!(metadata["authorization_servers"][0], issuer);

    // An unauthenticated call is answered with the challenge that names that
    // document — the discovery mechanism, not merely an error.
    let resp = rs
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .uri("/mcp")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let challenge = resp
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(challenge.contains(&format!("resource_metadata=\"{}\"", server.metadata_url())));
    assert!(challenge.contains("scope=\"mcp:read\""), "{challenge}");

    // And a real token gets through, verified against JWKS the guard fetched
    // by way of the metadata document.
    let resp = rs
        .oneshot(
            axum::http::Request::builder()
                .uri("/mcp")
                .header("authorization", format!("Bearer {access}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(body["scope"], "mcp:read");
}

/// The property RFC 8707 exists for: a token minted for one audience must not
/// validate at another. Without this, every resource server that trusts this
/// issuer is a confused deputy for every other one.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn a_token_for_another_audience_does_not_validate_here() {
    let (issuer, engine, app, resource_uri, suffix, _db) = listening_as().await;
    let access = mint_access_token(&app, &engine, &resource_uri, suffix, "mcp:read").await;

    let other = ResourceServer::new(ResourceServerConfig {
        issuer: issuer.clone(),
        resource_uri: format!("https://rs.oauth.test/other-{suffix}"),
        required_scopes: vec![],
        jwks_cache_ttl: Duration::from_secs(60),
    })
    .unwrap();

    let resp = resource_app(&other)
        .oneshot(
            axum::http::Request::builder()
                .uri("/mcp")
                .header("authorization", format!("Bearer {access}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(
        resp.headers()
            .get("www-authenticate")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("invalid_token")
    );
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn a_token_without_the_required_scope_is_forbidden_not_unauthorized() {
    let (issuer, engine, app, resource_uri, suffix, _db) = listening_as().await;
    // Minted with mcp:read only; the guarded route below wants mcp:write.
    let access = mint_access_token(&app, &engine, &resource_uri, suffix, "mcp:read").await;

    let server = ResourceServer::new(ResourceServerConfig {
        issuer,
        resource_uri,
        required_scopes: vec!["mcp:write".to_string()],
        jwks_cache_ttl: Duration::from_secs(60),
    })
    .unwrap();

    let resp = resource_app(&server)
        .oneshot(
            axum::http::Request::builder()
                .uri("/mcp")
                .header("authorization", format!("Bearer {access}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // The token is valid; the grant is not sufficient. RFC 6750 distinguishes
    // these, and a client can act on the difference: re-authorize for a wider
    // scope rather than re-authenticate.
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let challenge = resp
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(challenge.contains("insufficient_scope"));
    // The whole set the route needs (config floor + the guard's own), so a
    // client re-authorizing with it gets through on the next attempt.
    assert!(
        challenge.contains("scope=\"mcp:write mcp:read\""),
        "{challenge}"
    );
}

/// The token's header says what it is. A JWT this issuer signed that does not
/// declare `at+jwt` (an ID token, say), or that claims to have been issued in
/// the future, is not a bearer credential -- even with the right audience.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn a_resource_server_refuses_a_jwt_that_is_not_a_current_access_token() {
    let (issuer, engine, _app, resource_uri, _suffix, _db) = listening_as().await;
    let server = ResourceServer::new(ResourceServerConfig {
        issuer: issuer.clone(),
        resource_uri: resource_uri.clone(),
        required_scopes: vec![],
        jwks_cache_ttl: Duration::from_secs(60),
    })
    .unwrap();
    let rs = resource_app(&server);
    let get = |token: String| {
        rs.clone().oneshot(
            axum::http::Request::builder()
                .uri("/mcp")
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
    };
    let claims = |iat| access_claims(&issuer, "sub", &resource_uri, "mcp:read", iat);

    let ok = get(forge_jwt(&engine, Some("at+jwt"), claims(0)).await)
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    for token in [
        forge_jwt(&engine, None, claims(0)).await,
        forge_jwt(&engine, Some("JWT"), claims(0)).await,
        forge_jwt(&engine, Some("at+jwt"), claims(3600)).await,
        forge_jwt_without_kid(&engine, claims(0)).await,
    ] {
        assert_eq!(get(token).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    }
}

/// Verification is offline: once the keys are cached, valid tokens need
/// nothing from the authorization server, whatever other tokens arrive.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn cached_keys_keep_verifying_while_the_authorization_server_is_down() {
    use base64::Engine as _;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

    let (_, engine, _app, resource_uri, _suffix, _db) = listening_as().await;
    // The signing key is made on first use.
    engine.active_oauth_signing_key().await.unwrap();
    let keys: Vec<_> = engine
        .public_oauth_signing_keys()
        .await
        .unwrap()
        .into_iter()
        .map(|key| key.public_jwk)
        .collect();

    // The same keys behind a front that can be switched off.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let up = Arc::new(AtomicBool::new(true));
    let requests = Arc::new(AtomicUsize::new(0));
    let document = json!({ "jwks_uri": format!("{issuer}/jwks"), "keys": keys });
    let front = {
        let (up, requests) = (Arc::clone(&up), Arc::clone(&requests));
        Router::new().fallback(move || {
            requests.fetch_add(1, SeqCst);
            let answer = if up.load(SeqCst) {
                Ok(axum::Json(document.clone()))
            } else {
                Err(StatusCode::BAD_GATEWAY)
            };
            async move { answer }
        })
    };
    tokio::spawn(async move { axum::serve(listener, front).await.unwrap() });

    let server = ResourceServer::new(ResourceServerConfig {
        issuer: issuer.clone(),
        resource_uri: resource_uri.clone(),
        required_scopes: vec![],
        jwks_cache_ttl: Duration::from_secs(300),
    })
    .unwrap();
    let claims = access_claims(&issuer, "sub", &resource_uri, "mcp:read", 0);
    let valid = forge_jwt(&engine, Some("at+jwt"), claims).await;
    assert!(server.verify(&valid).await.is_ok());

    up.store(false, SeqCst);
    let b64 = |v: serde_json::Value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
    };
    let header = b64(json!({ "alg": "ES256", "typ": "at+jwt", "kid": "unknown" }));
    let unknown = format!("{header}.{}.AAAA", b64(json!({})));
    let before = requests.load(SeqCst);
    let refused = futures_util::future::join_all(
        (0..20).flat_map(|_| [server.verify("not a token"), server.verify(&unknown)]),
    )
    .await;
    for result in refused {
        assert_eq!(result.unwrap_err().status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(requests.load(SeqCst) - before, 1);
    assert!(server.verify(&valid).await.is_ok());
}
