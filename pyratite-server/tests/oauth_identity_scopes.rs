//! Identity claims and reserved OAuth scopes.

mod oauth_support;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use oauth_support::*;
use serde_json::{Value, json};
use tower::ServiceExt;

struct Setup {
    h: Harness,
    session: String,
    address: String,
    _database: test_db::TestDb,
}

/// A signed-in identity whose directory has a primary domain, so it has an
/// address. In its own database: other tests expect no domain.
async fn setup() -> Setup {
    setup_with_oidc(true).await
}

async fn setup_with_oidc(enable_oidc: bool) -> Setup {
    let database = test_db::TestDb::new();
    let h = harness_at(database.url(), false, |mut settings| {
        settings.enable_oidc = enable_oidc;
        settings.allow_dynamic_registration = true;
        settings
    })
    .await;
    let directory = h.engine.list_directories().await.unwrap()[0].id;
    h.engine.attach_domain(directory, "mail.test", true).await.unwrap();
    let session = h.sign_in().await;
    let address = format!("oauth-user-{}@mail.test", h.suffix);
    Setup {
        h,
        session,
        address,
        _database: database,
    }
}

impl Setup {
    async fn tokens(&self, client: &str, resource: Option<&str>, scope: &str) -> Value {
        let pkce = Pkce::generate();
        let uri = self.h.authorize_uri(client, &pkce, resource, Some(scope));
        let target = location(&self.h.get(&uri, Some(&self.session)).await);
        let code = query_param(&target, "code").unwrap_or_else(|| panic!("no code: {target}"));
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", CLIENT_REDIRECT),
            ("client_id", client),
            ("code_verifier", &pkce.verifier),
        ];
        self.token(&form).await
    }

    async fn refresh(&self, client: &str, tokens: &Value, scope: Option<&str>) -> Value {
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
            ("client_id", client),
        ];
        form.extend(scope.map(|scope| ("scope", scope)));
        self.token(&form).await
    }

    async fn token(&self, form: &[(&str, &str)]) -> Value {
        let response = self.h.post_form("/oauth2/token", form).await;
        let status = response.status();
        let body = body_json(response).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn patch_scopes(&self, resource: &str, scopes: &[&str]) -> StatusCode {
        let request = Request::patch(format!("/v1/oauth/resources/{}", percent_encode(resource)))
            .header("authorization", format!("Bearer {}", self.h.service_token))
            .header("content-type", "application/json")
            .body(Body::from(json!({ "scopes": scopes }).to_string()))
            .unwrap();
        self.h.app.clone().oneshot(request).await.unwrap().status()
    }

    /// The scopes the consent screen is given for this request.
    async fn consent_scopes(&self, client: &str, resource: Option<&str>, scope: &str) -> Value {
        let uri = self.h.authorize_uri(client, &Pkce::generate(), resource, Some(scope));
        let target = location(&self.h.get(&uri, Some(&self.session)).await);
        let flow = query_param(&target, "consent_flow").expect("consent");
        let path = format!("/v1/oauth/consent/{flow}");
        body_json(self.h.get(&path, Some(&self.session)).await).await["scopes"].clone()
    }
}

fn decode_claims(token: &str) -> Value {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.split('.').nth(1).unwrap())
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn access_claims_of(tokens: &Value) -> Value {
    decode_claims(tokens["access_token"].as_str().unwrap())
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn access_tokens_carry_the_address_only_with_the_email_scope() {
    let s = setup().await;
    let client = s.h.client(true).await;
    let resource = Some(s.h.resource_uri.as_str());

    let without = s.tokens(&client, resource, "mcp:read openid profile").await;
    let refreshed = s.refresh(&client, &without, None).await;
    for tokens in [&without, &refreshed] {
        let claims = access_claims_of(tokens);
        assert!(claims.get("email").is_none(), "{claims}");
        assert!(claims["directory_id"].is_string(), "{claims}");
        assert!(claims["address_id"].is_string(), "{claims}");
    }

    let narrowed = s.refresh(&client, &refreshed, Some("mcp:read")).await;
    assert_eq!(access_claims_of(&narrowed)["scope"], "mcp:read");

    let with = s.tokens(&client, resource, "mcp:read email").await;
    assert_eq!(access_claims_of(&with)["email"], s.address);
    let refreshed = s.refresh(&client, &with, None).await;
    assert_eq!(access_claims_of(&refreshed)["email"], s.address);
    let narrowed = s.refresh(&client, &refreshed, Some("mcp:read")).await;
    assert!(access_claims_of(&narrowed).get("email").is_none());
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn userinfo_refresh_requires_openid_before_rotation() {
    let s = setup().await;
    let client = s.h.client(true).await;
    let tokens = s.tokens(&client, None, "openid profile").await;
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
        ("client_id", &client),
        ("scope", "profile"),
    ];
    let refused = s.h.post_form("/oauth2/token", &form).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(refused).await["error"], "invalid_scope");

    let narrowed = s.refresh(&client, &tokens, Some("openid")).await;
    assert_eq!(narrowed["scope"], "openid");
    let access = narrowed["access_token"].as_str().unwrap();
    assert_eq!(s.h.bearer_get("/oauth2/userinfo", access).await.status(), StatusCode::OK);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn userinfo_returns_the_address_only_with_the_email_scope() {
    let s = setup().await;
    let client = s.h.client(true).await;
    for (scope, released) in [
        ("openid", false),
        ("openid profile", false),
        ("openid email", true),
        ("email profile openid", true),
    ] {
        let tokens = s.tokens(&client, None, scope).await;
        let access = tokens["access_token"].as_str().unwrap();
        let response = s.h.bearer_get("/oauth2/userinfo", access).await;
        assert_eq!(response.status(), StatusCode::OK, "{scope}");
        let info = body_json(response).await;
        assert!(info["address_id"].is_string(), "{scope}: {info}");
        for claim in ["address", "email"] {
            let expected = released.then(|| json!(s.address));
            assert_eq!(info.get(claim), expected.as_ref(), "{scope}: {claim}");
        }
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn id_tokens_carry_profile_claims_only_with_the_profile_scope() {
    let s = setup().await;
    let client = s.h.client(true).await;
    let resource = Some(s.h.resource_uri.as_str());
    let name = format!("oauth-user-{}", s.h.suffix);
    for (resource, scope, released) in [
        (None, "openid email", false),
        (None, "openid profile", true),
        (resource, "mcp:read openid", false),
        (resource, "mcp:read openid profile", true),
    ] {
        let tokens = s.tokens(&client, resource, scope).await;
        let claims = decode_claims(tokens["id_token"].as_str().unwrap());
        let expected = released.then(|| json!(name));
        for claim in ["preferred_username", "name"] {
            assert_eq!(claims.get(claim), expected.as_ref(), "{scope}: {claims}");
        }
        assert!(claims.get("email").is_none(), "{scope}: {claims}");
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn the_email_scope_is_shown_at_consent_and_in_discovery() {
    let s = setup().await;
    let client = s.h.client(false).await;
    let resource = Some(s.h.resource_uri.as_str());
    assert_eq!(
        s.consent_scopes(&client, resource, "mcp:read email").await,
        json!([
            { "scope": "mcp:read", "description": "Read your data" },
            { "scope": "email", "description": null },
        ])
    );
    assert_eq!(
        s.consent_scopes(&client, None, "openid email").await[1]["scope"],
        "email"
    );

    let metadata = body_json(s.h.get("/.well-known/openid-configuration", None).await).await;
    let listed = |field: &str| metadata[field].as_array().unwrap().contains(&json!("email"));
    assert!(listed("scopes_supported") && listed("claims_supported"), "{metadata}");
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn oauth_advertises_and_honors_email_without_oidc() {
    let s = setup_with_oidc(false).await;
    let metadata = body_json(s.h.get("/.well-known/oauth-authorization-server", None).await).await;
    let scopes = metadata["scopes_supported"].as_array().unwrap();
    assert!(scopes.contains(&json!("email")));
    assert!(!scopes.contains(&json!("openid")));
    assert!(!scopes.contains(&json!("profile")));

    let client = s.h.client(true).await;
    let resource = Some(s.h.resource_uri.as_str());
    let tokens = s.tokens(&client, resource, "mcp:read email").await;
    assert_eq!(access_claims_of(&tokens)["email"], s.address);
    assert!(tokens.get("id_token").is_none());
    let narrowed = s.refresh(&client, &tokens, Some("mcp:read")).await;
    assert!(access_claims_of(&narrowed).get("email").is_none());
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn resources_cannot_register_or_add_email() {
    let s = setup().await;
    let service = s.h.engine.list_services().await.unwrap()[0].id;
    let own = format!("https://rs.oauth.test/own-{}", s.h.suffix);
    let result = s.h.engine
        .create_oauth_resource(
            &own,
            service,
            vec!["email".into(), "mcp:read".into()],
            json!({}),
        )
        .await;
    assert!(matches!(
        result,
        Err(pyratite_engine::AuthError::Validation(
            pyratite_engine::ValidationError::Field { field: "scopes", .. }
        ))
    ));
    assert_eq!(
        s.patch_scopes(&s.h.resource_uri, &["mcp:read", "email"]).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn registration_counts_only_resource_scopes_towards_the_ceiling() {
    let s = setup().await;
    let body = json!({ "redirect_uris": [CLIENT_REDIRECT], "scope": "email mcp:read" });
    let response = s.h.post_json("/oauth2/register", body, None).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(body_json(response).await["scope"], "mcp:read");
}

/// As with `openid`: naming only identity scopes sets no scope limit.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn registering_for_identity_scopes_only_sets_no_limit() {
    let s = setup().await;
    let body = json!({ "redirect_uris": [CLIENT_REDIRECT], "scope": "openid profile email" });
    let response = s.h.post_json("/oauth2/register", body, None).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(body_json(response).await["scope"], "mcp:read mcp:write");
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn refreshing_a_legacy_resource_email_grant_is_refused() {
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;
    use pyratite_engine::db::ToDb;
    use pyratite_engine::schema::oauth_resource;

    let s = setup().await;
    let client = s.h.client(true).await;
    let tokens = s.tokens(&client, Some(&s.h.resource_uri), "mcp:read email").await;

    // Reproduce the stored scope lists of a pre-upgrade resource and grant.
    diesel::update(oauth_resource::table.filter(oauth_resource::resource_uri.eq(&s.h.resource_uri)))
        .set(oauth_resource::scopes.eq(vec!["mcp:read".to_string(), "email".to_string()].db()))
        .execute(&mut s.h.db().await)
        .await
        .unwrap();

    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
        ("client_id", &client),
    ];
    let response = s.h.post_form("/oauth2/token", &form).await;
    assert_eq!(body_json(response).await["error"], "invalid_scope");
}
