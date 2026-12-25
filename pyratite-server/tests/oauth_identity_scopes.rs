//! What the identity scopes `email` and `profile` release, and what happens
//! where a resource has a scope of its own called `email`.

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
    let database = test_db::TestDb::new();
    let h = harness_at(database.url(), false, |mut settings| {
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
async fn a_resource_keeps_its_own_email_scope() {
    let s = setup().await;
    let service = s.h.engine.list_services().await.unwrap()[0].id;
    let own = format!("https://rs.oauth.test/own-{}", s.h.suffix);
    s.h.engine
        .create_oauth_resource(
            &own,
            service,
            vec!["email".into(), "mcp:read".into()],
            json!({ "email": "Send mail for you" }),
        )
        .await
        .unwrap();
    let register = json!({ "redirect_uris": [CLIENT_REDIRECT], "scope": "email mcp:read" });
    let registered = body_json(s.h.post_json("/oauth2/register", register, None).await).await;
    let client = registered["client_id"].as_str().unwrap();
    assert_eq!(registered["scope"], "email mcp:read");
    assert_eq!(
        s.consent_scopes(client, Some(&own), "email").await,
        json!([{ "scope": "email", "description": "Send mail for you" }])
    );

    // It is the resource's scope, so the client's own list limits it.
    let limited = s.h.client(true).await;
    let uri = s.h.authorize_uri(&limited, &Pkce::generate(), Some(&own), Some("email"));
    let refused = location(&s.h.get(&uri, Some(&s.session)).await);
    assert_eq!(query_param(&refused, "error").as_deref(), Some("invalid_scope"));

    // Granted, it releases no address, now or after a refresh.
    let trusted = {
        use pyratite_engine::oauth::{NewOauthClient, RegistrationSource};
        let spec = NewOauthClient {
            client_name: "Mailer".into(),
            client_uri: None,
            logo_uri: None,
            redirect_uris: vec![CLIENT_REDIRECT.into()],
            grant_types: vec!["authorization_code".into(), "refresh_token".into()],
            scopes: vec!["email".into()],
            confidential: false,
            first_party: true,
            registration_source: RegistrationSource::Admin,
            audiences: None,
        };
        s.h.engine.create_oauth_client(spec).await.unwrap().0.client_id
    };
    let tokens = s.tokens(&trusted, Some(&own), "email").await;
    let refreshed = s.refresh(&trusted, &tokens, None).await;
    for tokens in [&tokens, &refreshed] {
        let claims = access_claims_of(tokens);
        assert_eq!(claims["scope"], "email");
        assert!(claims.get("email").is_none(), "{claims}");
    }

    // Changing its other scopes keeps it and the grant.
    let changed = s.patch_scopes(&own, &["email", "mcp:write"]).await;
    assert_eq!(changed, StatusCode::OK);
    let refreshed = s.refresh(&trusted, &refreshed, None).await;

    // Dropping it ends the grant, and it cannot come back.
    assert_eq!(s.patch_scopes(&own, &["mcp:write"]).await, StatusCode::OK);
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refreshed["refresh_token"].as_str().unwrap()),
        ("client_id", &trusted),
    ];
    let ended = s.h.post_form("/oauth2/token", &form).await;
    assert_eq!(body_json(ended).await["error"], "invalid_grant");
    let again = s.patch_scopes(&own, &["email", "mcp:write"]).await;
    assert_eq!(again, StatusCode::UNPROCESSABLE_ENTITY);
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
