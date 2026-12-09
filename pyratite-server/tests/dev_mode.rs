//! `pyratite-server dev`: with nothing configured but the database, a
//! browser on `http://localhost` signs up and signs in through the inline
//! flow, and gets a host-only session cookie it can use.
//!
//! ```sh
//! cargo test -p pyratite-server --no-default-features --features sqlite --test dev_mode
//! DATABASE_URL=postgres://localhost/postgres \
//!   cargo test -p pyratite-server --test dev_mode -- --ignored
//! ```

#[path = "../../pyratite-engine/tests/support/test_db.rs"]
mod test_db;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;

use pyratite::EmbeddedProvider;
use pyratite_server::config::ServerConfig;

const ORIGIN: &str = "http://localhost:3000";
const PASSWORD: &str = "correct horse battery staple";

struct Browser {
    app: axum::Router,
    cookie: Option<String>,
}

impl Browser {
    async fn send(&mut self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", ORIGIN)
            .header("accept", "application/json");
        if let Some(cookie) = &self.cookie {
            request = request.header("cookie", cookie);
        }
        let request = match body {
            Some(body) => request
                .header("content-type", "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        if let Some(set_cookie) = response.headers().get("set-cookie") {
            let set_cookie = set_cookie.to_str().unwrap();
            assert!(
                !set_cookie.to_ascii_lowercase().contains("domain="),
                "development cookies are host-only: {set_cookie}"
            );
            self.cookie = Some(set_cookie.split(';').next().unwrap().to_string());
        }
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, body)
    }

    /// Starts an inline flow and names `username` in it.
    async fn identify(&mut self, username: &str) -> (String, String) {
        let (status, flow) = self.send("GET", "/v1/login", None).await;
        assert_eq!(status, StatusCode::OK, "{flow}");
        let id = flow["flow_id"].as_str().unwrap().to_string();
        let csrf = flow["csrf_token"].as_str().unwrap().to_string();
        let (status, body) = self
            .send(
                "POST",
                &format!("/v1/flows/{id}/identify"),
                Some(json!({ "identifier": username, "csrf_token": csrf })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        (id, csrf)
    }

    async fn whoami(&mut self) -> Value {
        let (status, body) = self.send("GET", "/v1/whoami", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a Postgres role that can create databases via DATABASE_URL")]
async fn sign_up_and_sign_in_on_localhost_with_dev_defaults() {
    let db = test_db::TestDb::new();
    let url = db.url();
    let config = ServerConfig::dev_from_lookup(|key| (key == "DATABASE_URL").then(|| url.clone()))
        .unwrap();
    assert_eq!(config.auth_ui_origin, ORIGIN);
    let embedded = Arc::new(EmbeddedProvider::new(config.embedded_config()).await.unwrap());
    let app = pyratite_server::api::router(embedded, Arc::new(config))
        .await
        .unwrap();

    let mut browser = Browser { app: app.clone(), cookie: None };
    let (status, registration) = browser.send("GET", "/v1/registration", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(registration["enabled"], true, "sign-up is open on a new database");

    let (id, csrf) = browser.identify("dev-user").await;
    let (status, body) = browser
        .send(
            "POST",
            &format!("/v1/flows/{id}/register"),
            Some(json!({ "password": PASSWORD, "csrf_token": csrf })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(browser.whoami().await["username"], "dev-user");

    let mut browser = Browser { app, cookie: None };
    let (id, csrf) = browser.identify("dev-user").await;
    let (status, body) = browser
        .send(
            "POST",
            &format!("/v1/flows/{id}/password"),
            Some(json!({ "password": PASSWORD, "csrf_token": csrf })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(browser.whoami().await["username"], "dev-user");
}
