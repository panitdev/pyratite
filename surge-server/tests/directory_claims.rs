//! Directory/address claims must agree across sessions and OAuth surfaces.
// PostgreSQL only until the SQLite test harness lands (surge-xkl, phase 3).
#![cfg(feature = "postgres")]
mod oauth_support;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use diesel::prelude::*;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use oauth_support::*;
use serde_json::{Value, json};
use surge_engine::schema::{browser_session, browser_session_account as member, directory};
use surge_engine::{AuthMethod, NamePolicy, Username};
use tower::ServiceExt;
use uuid::Uuid;

fn assert_session(body: &Value, expected: &Value) {
    for key in [
        "directory_id",
        "directory_kind",
        "username",
        "address",
        "address_id",
    ] {
        assert_eq!(body[key], expected[key], "{key}: {body}");
    }
}

fn assert_access(body: &Value, expected: &Value) {
    assert_eq!(body["directory_id"], expected["directory_id"]);
    assert_eq!(body["address_id"], expected["address_id"]);
    if expected["address"].is_null() {
        assert!(body.get("email").is_none(), "{body}");
    } else {
        assert_eq!(body["email"], expected["address"]);
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a disposable Postgres via DATABASE_URL")]
async fn directory_and_address_claims_agree_on_every_surface() {
    let database = Database::new();
    let h = harness_at(database.url.clone(), false, |settings| settings).await;
    let client = h.client(true).await;
    let mut conn = AsyncPgConnection::establish(&database.url).await.unwrap();
    let primary = format!("claims-{}.example", h.suffix);
    for (kind, domain) in [("open", None), ("managed", Some(primary.as_str()))] {
        let directory_id = Uuid::now_v7();
        diesel::insert_into(directory::table)
            .values((
                directory::id.eq(directory_id),
                directory::kind.eq(kind),
                directory::name_policy.eq(diesel::dsl::sql::<
                    surge_engine::schema::sql_types::NamePolicy,
                >("'dotted'::surge.name_policy")),
            ))
            .execute(&mut conn)
            .await
            .unwrap();
        if let Some(domain) = domain {
            h.engine
                .attach_domain(directory_id, domain, true)
                .await
                .unwrap();
        }
        let identity = h
            .engine
            .create_identity(
                directory_id,
                &Username::with_policy("alice.smith", NamePolicy::Dotted).unwrap(),
                "Alice",
            )
            .await
            .unwrap();
        let issued = h
            .engine
            .mint_session(identity.id, AuthMethod::Password)
            .await
            .unwrap();
        let address_id = issued.session.claims.address_id;
        let expected = json!({
            "directory_id": directory_id, "directory_kind": kind, "username": "alice.smith",
            "address_id": address_id, "address": domain.map(|d| format!("alice.smith@{d}")),
        });
        assert_session(&serde_json::to_value(&issued.session).unwrap(), &expected);
        let verified = h.engine.verify_session(&issued.token).await.unwrap();
        assert_session(&serde_json::to_value(&verified).unwrap(), &expected);
        let cookie = issued.token.expose_secret();
        let response = service_post(&h, "/v1/sessions/verify", json!({"token": cookie})).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_session(&body_json(response).await, &expected);
        let response = h.get("/v1/whoami", Some(cookie)).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_session(&body_json(response).await, &expected);

        let browser = h.engine.create_browser_session().await.unwrap();
        let account: Uuid = diesel::insert_into(member::table)
            .values((
                member::browser_session_id.eq(browser.id),
                member::identity_id.eq(identity.id.into_uuid()),
                member::session_id.eq(issued.session.id.into_uuid()),
            ))
            .returning(member::account_id)
            .get_result(&mut conn)
            .await
            .unwrap();
        diesel::update(browser_session::table.find(browser.id))
            .set(browser_session::default_account_id.eq(account))
            .execute(&mut conn)
            .await
            .unwrap();
        for selector in [None, Some(account)] {
            let (_, resolved) = h
                .engine
                .resolve_browser_session(&browser.token, selector)
                .await
                .unwrap();
            assert_session(&serde_json::to_value(&resolved).unwrap(), &expected);
        }
        let response = service_post(
            &h,
            "/v1/sessions/resolve-browser",
            json!({
                "token": browser.token.expose_secret(), "account_id": account,
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_session(&body_json(response).await["session"], &expected);
        let response = h
            .app
            .clone()
            .oneshot(
                Request::get("/v1/whoami")
                    .header(
                        "cookie",
                        format!("surge_browser={}", browser.token.expose_secret()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_session(&body_json(response).await, &expected);

        // Both resource tokens and userinfo tokens carry canonical claims.
        for resource in [Some(h.resource_uri.as_str()), None] {
            let pkce = Pkce::generate();
            let uri = h.authorize_uri(
                &client,
                &pkce,
                resource,
                Some(if resource.is_some() {
                    "mcp:read openid"
                } else {
                    "openid"
                }),
            );
            let response = h.get(&uri, Some(cookie)).await;
            let code = query_param(&location(&response), "code").unwrap();
            let response = h
                .post_form(
                    "/oauth2/token",
                    &[
                        ("grant_type", "authorization_code"),
                        ("code", &code),
                        ("redirect_uri", CLIENT_REDIRECT),
                        ("client_id", &client),
                        ("code_verifier", &pkce.verifier),
                    ],
                )
                .await;
            assert_eq!(response.status(), StatusCode::OK);
            let tokens = body_json(response).await;
            let access = tokens["access_token"].as_str().unwrap();
            let claims = decode_claims(access);
            assert_access(&claims, &expected);
            let verified_shape: surge::resource::ResourceClaims =
                serde_json::from_value(claims).unwrap();
            assert_eq!(verified_shape.directory_id, Some(directory_id));
            assert_eq!(verified_shape.address_id, Some(address_id));
            assert_eq!(
                serde_json::to_value(&verified_shape).unwrap()["email"],
                expected["address"]
            );
            if resource.is_none() {
                let response = h.bearer_get("/oauth2/userinfo", access).await;
                assert_eq!(response.status(), StatusCode::OK);
                let info = body_json(response).await;
                assert_session(&info, &expected);
                assert_access(&info, &expected);
                // Still accept signed pre-cutover tokens without tenancy claims.
                let legacy_claims = access_claims(
                    ISSUER,
                    &identity.id.to_string(),
                    surge_engine::oauth::USERINFO_AUDIENCE,
                    "openid",
                    0,
                );
                let legacy_shape: surge::resource::ResourceClaims =
                    serde_json::from_value(legacy_claims).unwrap();
                assert!(legacy_shape.directory_id.is_none());
                assert!(legacy_shape.address_id.is_none());
                assert!(legacy_shape.email.is_none());
                let legacy = forge_jwt(
                    &h.engine,
                    Some("at+jwt"),
                    access_claims(
                        ISSUER,
                        &identity.id.to_string(),
                        surge_engine::oauth::USERINFO_AUDIENCE,
                        "openid",
                        0,
                    ),
                )
                .await;
                let response = h.bearer_get("/oauth2/userinfo", &legacy).await;
                assert_eq!(response.status(), StatusCode::OK);
                assert_session(&body_json(response).await, &expected);
            }
            let response = h
                .post_form(
                    "/oauth2/token",
                    &[
                        ("grant_type", "refresh_token"),
                        ("client_id", &client),
                        ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
                    ],
                )
                .await;
            assert_eq!(response.status(), StatusCode::OK);
            let refreshed = body_json(response).await;
            assert_access(
                &decode_claims(refreshed["access_token"].as_str().unwrap()),
                &expected,
            );
        }
        // Attaching a primary domain changes the address, never the address ID.
        if domain.is_none() {
            h.engine
                .attach_domain(directory_id, &format!("later-{}.example", h.suffix), true)
                .await
                .unwrap();
            let resolved = h.engine.verify_session(&issued.token).await.unwrap();
            assert_eq!(
                resolved.claims.address,
                Some(format!("alice.smith@later-{}.example", h.suffix))
            );
            assert_eq!(resolved.claims.address_id, address_id);
        }
    }
}

fn decode_claims(token: &str) -> Value {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.split('.').nth(1).unwrap())
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// Keep the shared OAuth suite's single-directory database untouched.
struct Database {
    admin: diesel::PgConnection,
    name: String,
    url: String,
}

impl Database {
    fn new() -> Self {
        use diesel::connection::SimpleConnection;
        let base = std::env::var("DATABASE_URL").unwrap();
        let mut admin = diesel::PgConnection::establish(&base).unwrap();
        let name = format!("surge_claims_{}", Uuid::now_v7().simple());
        admin
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .unwrap();
        let mut url = url::Url::parse(&base).unwrap();
        url.set_path(&format!("/{name}"));
        Self {
            admin,
            name,
            url: url.to_string(),
        }
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        use diesel::connection::SimpleConnection;
        self.admin
            .batch_execute(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
            .unwrap();
    }
}

async fn service_post(h: &Harness, uri: &str, body: Value) -> axum::response::Response {
    h.app
        .clone()
        .oneshot(
            Request::post(uri)
                .header("authorization", format!("Bearer {}", h.service_token))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}
