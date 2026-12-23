//! What a display name and an avatar may be, on every path that stores one.
//!
//! ```sh
//! DATABASE_URL=postgres://... cargo test -p pyratite-server --test profile_values -- --ignored
//! cargo test -p pyratite-server --no-default-features --features sqlite --test profile_values
//! ```

mod oauth_support;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use diesel::{ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use oauth_support::*;
use pyratite_engine::db::ToDb;
use serde_json::{Value, json};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery staple";

fn unique() -> String {
    format!("n{}", &uuid::Uuid::new_v4().simple().to_string()[..20])
}

async fn service(h: &Harness) -> String {
    let token = pyratite_engine::ServiceToken::generate();
    let grants = ["direct_auth", "identity_write"];
    h.engine
        .create_service(&unique(), token.hash(), grants.map(String::from).to_vec(), vec![])
        .await
        .unwrap();
    token.expose_secret().to_owned()
}

async fn call(h: &Harness, token: &str, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = h.app.clone().oneshot(request).await.unwrap();
    (response.status(), body_json(response).await)
}

/// Registers through the browser flow.
async fn sign_up(h: &Harness, name: &str) -> (StatusCode, Value) {
    let request = Request::get("/v1/login")
        .header("accept", "application/json")
        .header("origin", AUTH_UI_ORIGIN)
        .body(Body::empty())
        .unwrap();
    let flow = body_json(h.app.clone().oneshot(request).await.unwrap()).await;
    let (id, csrf) = (flow["flow_id"].as_str().unwrap(), &flow["csrf_token"]);
    let identify = json!({ "identifier": unique(), "csrf_token": csrf });
    h.post_json(&format!("/v1/flows/{id}/identify"), identify, None).await;
    let register = json!({ "password": PASSWORD, "display_name": name, "csrf_token": csrf });
    let response = h.post_json(&format!("/v1/flows/{id}/register"), register, None).await;
    (response.status(), body_json(response).await)
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn every_write_path_checks_the_display_name() {
    let h = harness().await;
    let long = "x".repeat(pyratite_engine::MAX_DISPLAY_NAME_CHARS + 1);
    let registration = |name: &str| {
        json!({ "identifier": unique(), "password": PASSWORD, "display_name": name })
    };
    let directory = h.engine.list_directories().await.unwrap()[0].id;
    let token = service(&h).await;
    let (_, member) = call(&h, &token, "POST", "/v1/register", registration("")).await;
    let profile = format!("/v1/identities/{}/profile", member["id"].as_str().unwrap());

    let cases = [
        (long.as_str(), false),
        ("Ali\u{202e}ecila", false),
        ("Alice\nAdmin", false),
        ("علی\u{200c}رضا 👩\u{200d}💻", true),
    ];
    for (name, accepted) in cases {
        // Another service, so that the registration limit is not reached.
        let token = service(&h).await;
        let answers = [
            sign_up(&h, name).await,
            call(&h, &token, "POST", "/v1/register", registration(name)).await,
            call(&h, &token, "POST", "/v1/register-and-authenticate", registration(name)).await,
            call(&h, &token, "PATCH", &profile, json!({ "display_name": name })).await,
        ];
        for (path, (status, body)) in answers.into_iter().enumerate() {
            if accepted {
                assert!(status.is_success(), "path {path}, {name:?}: {body}");
            } else {
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "path {path}: {body}");
                assert_eq!(body["error"], "validation_error");
            }
        }
        let seed = pyratite_engine::LinkSeed {
            directory_id: directory,
            username: pyratite_engine::Username::new(&unique()).unwrap(),
            display_name: name.to_owned(),
        };
        let linked = h.engine.authenticate_by_link("test", &unique(), &seed).await;
        assert_eq!(linked.is_ok(), accepted, "link, {name:?}");
    }
    // Sign-up forms that ask for no name send an empty one.
    assert_eq!(sign_up(&h, "").await.0, StatusCode::CREATED);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn an_avatar_is_an_http_url() {
    let h = harness().await;
    let token = service(&h).await;
    h.sign_in().await;
    let profile = format!("/v1/identities/{}/profile", h.identity_id().await);
    for (url, status) in [
        (json!("javascript:alert(1)"), StatusCode::UNPROCESSABLE_ENTITY),
        (json!("data:image/svg+xml,<svg/>"), StatusCode::UNPROCESSABLE_ENTITY),
        (json!("https://img.test/a.png"), StatusCode::OK),
        (json!("http://img.test/a.png"), StatusCode::OK),
        (json!(null), StatusCode::OK),
    ] {
        // Nothing is stored when either field is refused.
        let patch = json!({ "display_name": "Changed", "avatar_url": url });
        let (got, body) = call(&h, &token, "PATCH", &profile, patch).await;
        assert_eq!(got, status, "{url}: {body}");
        let stored = h.engine.get_identity(h.identity_id().await).await.unwrap();
        assert_eq!(stored.display_name == "Changed", status == StatusCode::OK);
        call(&h, &token, "PATCH", &profile, json!({ "display_name": "Before" })).await;
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn values_stored_earlier_still_sign_in() {
    use pyratite_engine::schema::identity;
    let h = harness().await;
    let token = service(&h).await;
    let username = unique();
    let credentials = json!({ "identifier": username, "password": PASSWORD });
    let mut registration = credentials.clone();
    registration["display_name"] = json!("Alice");
    let (_, member) = call(&h, &token, "POST", "/v1/register", registration).await;
    let id: uuid::Uuid = member["id"].as_str().unwrap().parse().unwrap();
    let name = format!("\u{202e}{}", "x".repeat(5000));
    diesel::update(identity::table.find(id.db()))
        .set((identity::display_name.eq(&name), identity::avatar_url.eq("data:,x")))
        .execute(&mut h.db().await)
        .await
        .unwrap();

    let (status, body) = call(&h, &token, "POST", "/v1/authenticate/password", credentials).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let whoami = h.get("/v1/whoami", body["token"].as_str()).await;
    assert_eq!(whoami.status(), StatusCode::OK);
    let whoami = body_json(whoami).await;
    assert_eq!(whoami["identity"]["display_name"], name);
    assert_eq!(whoami["identity"]["avatar_url"], "data:,x");
}
