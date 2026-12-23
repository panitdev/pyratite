//! What an OAuth client is told when the server itself fails: that it did,
//! and nothing about how.

mod oauth_support;

use axum::http::StatusCode;
use oauth_support::*;

const GENERIC: &str = "internal server error";

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn a_database_error_is_answered_with_a_fixed_message() {
    // Its own database: tables are taken away.
    let database = test_db::TestDb::new();
    let h = harness_at(database.url(), false, |settings| settings).await;
    let session = h.sign_in().await;
    let client = h.client(false).await;
    let trusted = h.client(true).await;
    let pkce = Pkce::generate();
    let code = h.authorize_code(&trusted, &session, &pkce).await;
    let remove = |table: &str| {
        test_db::exec(
            &mut database.conn(),
            &format!("ALTER TABLE pyratite.{table} RENAME TO {table}_gone"),
        );
    };
    let uri = h.authorize_uri(&client, &pkce, Some(&h.resource_uri), Some("mcp:read"));

    // On the client's redirect.
    remove("oauth_consent");
    let target = location(&h.get(&uri, Some(&session)).await);
    assert_eq!(query_param(&target, "error").as_deref(), Some("server_error"));
    assert_eq!(query_param(&target, "error_description").as_deref(), Some(GENERIC));

    // From the token endpoint.
    remove("oauth_signing_key");
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", CLIENT_REDIRECT),
        ("client_id", &trusted),
        ("code_verifier", &pkce.verifier),
    ];
    let response = h.post_form("/oauth2/token", &form).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = body_json(response).await;
    assert_eq!(body["error"], "server_error");
    assert_eq!(body["error_description"], GENERIC);

    // On the error page, before the client is known.
    remove("oauth_client");
    let response = h.get(&uri, Some(&session)).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let page = body_text(response).await;
    assert!(page.contains(&format!("<p>{GENERIC}</p>")), "{page}");
}

/// Messages written for the client stay as they were.
#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn a_request_error_still_says_what_is_wrong() {
    let h = harness().await;
    let session = h.sign_in().await;
    let client = h.client(true).await;
    let uri = h.authorize_uri(&client, &Pkce::generate(), Some("not a uri"), None);
    let target = location(&h.get(&uri, Some(&session)).await);
    assert_eq!(query_param(&target, "error").as_deref(), Some("invalid_target"));
    assert_eq!(
        query_param(&target, "error_description").as_deref(),
        Some("validation error: resource: invalid URL")
    );
}
