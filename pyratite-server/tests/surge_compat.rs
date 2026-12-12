//! A browser client from before the rename, which knows only `X-Surge-*`
//! headers and `surge_*` cookies, against the current server.
mod oauth_support;

use std::collections::BTreeMap;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
    response::Response,
};
use oauth_support::*;
use serde_json::{Value, json};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";

/// Keeps only `surge_*` cookies, as an old proxy does.
struct OldClient {
    app: Router,
    jar: BTreeMap<String, String>,
}

impl OldClient {
    fn new(app: &Router) -> Self {
        Self {
            app: app.clone(),
            jar: BTreeMap::new(),
        }
    }

    async fn call(
        &mut self,
        method: Method,
        path: &str,
        account: Option<&str>,
        body: Option<Value>,
    ) -> Response {
        let cookies: Vec<_> = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let mut request = Request::builder()
            .method(&method)
            .uri(path)
            .header("origin", AUTH_UI_ORIGIN)
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .header("cookie", cookies.join("; "));
        if method != Method::GET {
            request = request.header("x-surge-csrf", "1");
        }
        if let Some(account) = account {
            request = request.header("x-surge-account", account);
        }
        let body = body.map_or(Body::empty(), |b| Body::from(b.to_string()));
        let response = self
            .app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        for cookie in response.headers().get_all("set-cookie") {
            let cookie = cookie.to_str().unwrap();
            let (name, value) = cookie.split(';').next().unwrap().split_once('=').unwrap();
            if !name.starts_with("surge_") {
                continue;
            }
            if cookie.contains("Max-Age=0") {
                self.jar.remove(name);
            } else {
                self.jar.insert(name.into(), value.into());
            }
        }
        response
    }

    /// Registers a new identity through the browser flow.
    async fn sign_up(&mut self, login: &str) {
        let flow = body_json(self.call(Method::GET, login, None, None).await).await;
        let id = flow["flow_id"].as_str().unwrap();
        let csrf = &flow["csrf_token"];
        let name = uuid::Uuid::now_v7().simple().to_string();
        let response = self
            .call(
                Method::POST,
                &format!("/v1/flows/{id}/identify"),
                None,
                Some(json!({"identifier": name, "csrf_token": csrf})),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let response = self
            .call(
                Method::POST,
                &format!("/v1/flows/{id}/register"),
                None,
                Some(json!({"password": PASSWORD, "csrf_token": csrf})),
            )
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    async fn whoami(&mut self, account: Option<&str>) -> Response {
        self.call(Method::GET, "/v1/whoami", account, None).await
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL against a disposable Postgres")]
async fn an_old_client_signs_in_and_out() {
    let h = harness_mode(false, |s| s).await;
    let mut client = OldClient::new(&h.app);
    client.sign_up("/v1/login").await;
    assert_eq!(client.jar.keys().collect::<Vec<_>>(), ["surge_session"]);
    assert_eq!(client.whoami(None).await.status(), StatusCode::OK);

    let response = client.call(Method::POST, "/v1/logout", None, None).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(client.jar.is_empty(), "both names are cleared");
    assert_eq!(client.whoami(None).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL against a disposable Postgres")]
async fn an_old_client_switches_accounts_and_authorizes() {
    let h = harness_mode(true, |s| s).await;
    let mut client = OldClient::new(&h.app);
    client.sign_up("/v1/login").await;
    assert_eq!(client.jar.keys().collect::<Vec<_>>(), ["surge_browser"]);
    client.sign_up("/v1/login?intent=add_account").await;

    let listed = client.call(Method::GET, "/v1/accounts", None, None).await;
    let listed = body_json(listed).await;
    let accounts: Vec<_> = listed["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["account_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(accounts.len(), 2);
    for account in &accounts {
        let response = client.whoami(Some(account)).await;
        assert_eq!(response.headers()["x-surge-account"], account.as_str());
    }

    // The OAuth half is mounted outside `/v1` and reads the cookie too.
    let oauth = h.client(false).await;
    let uri = h.authorize_uri(
        &oauth,
        &Pkce::generate(),
        Some(&h.resource_uri),
        Some("mcp:read"),
    );
    let uri = format!("{uri}&account_id={}", accounts[0]);
    let response = client.call(Method::GET, &uri, None, None).await;
    assert!(query_param(&location(&response), "consent_flow").is_some());

    let response = client.call(Method::POST, "/v1/logout-all", None, None).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(client.jar.is_empty());
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires DATABASE_URL against a disposable Postgres")]
async fn preflights_allow_the_old_headers() {
    let h = harness_mode(true, |s| s).await;
    for (path, wanted) in [
        ("/v1/whoami", &["x-surge-csrf", "x-surge-account"][..]),
        ("/v1/accounts", &["x-surge-csrf"]),
    ] {
        let request = Request::options(path)
            .header("origin", AUTH_UI_ORIGIN)
            .header("sec-fetch-site", "cross-site")
            .header("access-control-request-method", "GET")
            .header("access-control-request-headers", wanted.join(","))
            .body(Body::empty())
            .unwrap();
        let response = h.app.clone().oneshot(request).await.unwrap();
        let allowed = response.headers()["access-control-allow-headers"]
            .to_str()
            .unwrap();
        for header in wanted {
            assert!(allowed.contains(header), "{path}: {allowed}");
        }
    }
}
