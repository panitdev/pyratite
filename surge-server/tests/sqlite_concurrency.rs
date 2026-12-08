//! Single-use guarantees under parallel requests on the SQLite backend,
//! where `FOR UPDATE` compiles to nothing and `BEGIN IMMEDIATE` is what
//! serializes redemptions and rotations. Each test runs on its own temporary
//! database file and needs no server:
//!
//! ```sh
//! cargo test -p surge-server --no-default-features --features sqlite --test sqlite_concurrency
//! ```
#![cfg(feature = "sqlite")]

mod oauth_support;

use axum::http::StatusCode;
use futures_util::future::join_all;
use oauth_support::*;

/// A database file in the system temp directory, removed (with its WAL
/// files) when dropped.
struct TempDb(std::path::PathBuf);

impl TempDb {
    fn new() -> Self {
        let name = format!(
            "surge-sqlite-concurrency-{}.db",
            uuid::Uuid::new_v4().simple()
        );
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

const PARALLEL: usize = 8;

/// Posts the same token request `PARALLEL` times at once, each as its own
/// task, and returns every status with its body.
async fn race_token(
    h: &Harness,
    form: Vec<(&'static str, String)>,
) -> Vec<(StatusCode, serde_json::Value)> {
    let tasks = (0..PARALLEL).map(|_| {
        let app = h.app.clone();
        let form = form.clone();
        tokio::spawn(async move {
            use tower::ServiceExt;
            let body = form
                .iter()
                .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            let resp = app
                .oneshot(
                    axum::http::Request::post("/oauth2/token")
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(axum::body::Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            (status, body_json(resp).await)
        })
    });
    join_all(tasks)
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect()
}

async fn token(h: &Harness, form: &[(&str, &str)]) -> (StatusCode, serde_json::Value) {
    let resp = h.post_form("/oauth2/token", form).await;
    let status = resp.status();
    (status, body_json(resp).await)
}

/// Exactly one of the winners, and every loser is a plain `invalid_grant`
/// (not a 500 from "database is locked").
fn one_winner(results: Vec<(StatusCode, serde_json::Value)>) -> serde_json::Value {
    let mut winners = Vec::new();
    for (status, body) in results {
        match status {
            StatusCode::OK => winners.push(body),
            StatusCode::BAD_REQUEST => assert_eq!(body["error"], "invalid_grant", "{body}"),
            other => panic!("unexpected {other}: {body}"),
        }
    }
    assert_eq!(winners.len(), 1, "exactly one request may succeed");
    winners.pop().unwrap()
}

async fn code_grant(h: &Harness) -> (String, String, Pkce) {
    let session = h.sign_in().await;
    let client_id = h.client(true).await;
    let pkce = Pkce::generate();
    let code = h.authorize_code(&client_id, &session, &pkce).await;
    (client_id, code, pkce)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_redemptions_of_one_code_issue_one_token() {
    let db = TempDb::new();
    let h = harness_at(db.url(), false, |settings| settings).await;
    let (client_id, code, pkce) = code_grant(&h).await;

    let results = race_token(
        &h,
        vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code),
            ("redirect_uri", CLIENT_REDIRECT.to_string()),
            ("client_id", client_id),
            ("code_verifier", pkce.verifier.clone()),
        ],
    )
    .await;
    let winner = one_winner(results);
    assert!(winner["access_token"].is_string());
    assert!(winner["refresh_token"].is_string());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_refreshes_of_one_token_rotate_once_and_kill_the_family() {
    let db = TempDb::new();
    let h = harness_at(db.url(), false, |settings| settings).await;
    let (client_id, code, pkce) = code_grant(&h).await;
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

    let results = race_token(
        &h,
        vec![
            ("grant_type", "refresh_token".to_string()),
            (
                "refresh_token",
                first["refresh_token"].as_str().unwrap().to_string(),
            ),
            ("client_id", client_id.clone()),
        ],
    )
    .await;
    let winner = one_winner(results);

    // Every loser ran after the winner had spent the token, so each was a
    // replay, and a replay revokes the family: the winner's successor is dead.
    let (status, body) = token(
        &h,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", winner["refresh_token"].as_str().unwrap()),
            ("client_id", &client_id),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_grant");
}
