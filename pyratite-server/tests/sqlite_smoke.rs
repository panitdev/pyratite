//! End-to-end smoke test of the SQLite backend: migrate a fresh database
//! file, register an identity, sign in, authorize a client with PKCE, redeem
//! the code, and rotate the refresh token (including reuse detection).
//!
//! Needs no database server, so it is not `#[ignore]`d:
//!
//! ```sh
//! cargo test -p pyratite-server --no-default-features --features sqlite --test sqlite_smoke
//! ```
#![cfg(feature = "sqlite")]

mod oauth_support;

use axum::http::StatusCode;
use oauth_support::*;

/// A database file in the system temp directory, removed (with its WAL
/// files) when dropped.
struct TempDb(std::path::PathBuf);

impl TempDb {
    fn new() -> Self {
        let name = format!("pyratite-sqlite-smoke-{}.db", uuid::Uuid::new_v4().simple());
        Self(std::env::temp_dir().join(name))
    }

    fn url(&self) -> String {
        format!("sqlite://{}", self.0.display())
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let mut path = self.0.clone().into_os_string();
            path.push(suffix);
            let _ = std::fs::remove_file(path);
        }
    }
}

async fn token(h: &Harness, form: &[(&str, &str)]) -> (StatusCode, serde_json::Value) {
    let resp = h.post_form("/oauth2/token", form).await;
    let status = resp.status();
    (status, body_json(resp).await)
}

#[tokio::test]
async fn sign_in_and_oauth_code_and_refresh_on_sqlite() {
    let db = TempDb::new();
    let h = harness_at(db.url(), false, |settings| settings).await;

    // Migrations ran and seeded the default directory and the UserInfo
    // audience.
    assert_eq!(h.engine.list_directories().await.unwrap().len(), 1);
    h.engine.oauth_userinfo_resource().await.unwrap();

    let session = h.sign_in().await;
    let identity = h.identity_id().await;

    let client_id = h.client(true).await;
    let pkce = Pkce::generate();
    let code = h.authorize_code(&client_id, &session, &pkce).await;

    let (status, first) = token(
        &h,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", CLIENT_REDIRECT),
            ("client_id", &client_id),
            ("code_verifier", &pkce.verifier),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["scope"], "mcp:read");
    let claims = decode_claims(first["access_token"].as_str().unwrap());
    assert_eq!(claims["aud"], h.resource_uri);
    assert_eq!(claims["sub"], identity.to_string());

    // The code is single-use.
    let (status, _) = token(
        &h,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", CLIENT_REDIRECT),
            ("client_id", &client_id),
            ("code_verifier", &pkce.verifier),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let refresh_one = first["refresh_token"].as_str().unwrap().to_string();
    let (status, second) = token(
        &h,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_one),
            ("client_id", &client_id),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    let refresh_two = second["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(refresh_one, refresh_two, "refresh tokens must rotate");

    // Replaying the spent token ends the whole family.
    let (status, _) = token(
        &h,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_one),
            ("client_id", &client_id),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = token(
        &h,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_two),
            ("client_id", &client_id),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The sweeps run their SQLite-specific SQL without error.
    h.engine.gc_expired_sessions().await.unwrap();
    h.engine
        .gc_unused_cimd_clients(std::time::Duration::from_secs(1))
        .await
        .unwrap();
}

fn decode_claims(token: &str) -> serde_json::Value {
    use base64::Engine as _;

    let payload = token.split('.').nth(1).expect("not a JWT");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("payload is not base64url");
    serde_json::from_slice(&bytes).expect("payload is not JSON")
}
