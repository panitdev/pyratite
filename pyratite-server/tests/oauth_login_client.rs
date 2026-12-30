//! `oauth` on `GET /v1/flows/{id}`: the sign-in page learns which app is
//! asking, and is never told a name or destination the link made up.

mod oauth_support;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use oauth_support::*;
use serde_json::{Value, json};
use tower::ServiceExt;

/// Follows a redirect to the sign-in page and reads its flow as the page does.
async fn flow_after(h: &Harness, mut resp: Response) -> Value {
    if location(&resp).contains("/v1/login?") {
        resp = h.get(&location(&resp), None).await;
    }
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let id = query_param(&location(&resp), "flow").expect("no flow");
    let cookies = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|c| c.to_str().unwrap().split(';').next().unwrap())
        .collect::<Vec<_>>()
        .join("; ");
    let request = Request::get(format!("/v1/flows/{id}"))
        .header("cookie", cookies)
        .header("origin", AUTH_UI_ORIGIN)
        .body(Body::empty())
        .unwrap();
    let resp = h.app.clone().oneshot(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    body_json(resp).await
}

/// The flow of a hand-written `/v1/login` link.
async fn flow_for_link(h: &Harness, return_to: &str) -> Value {
    let link = format!("/v1/login?return_to={}", percent_encode(return_to));
    flow_after(h, h.get(&link, None).await).await
}

fn uri(h: &Harness, client_id: &str) -> String {
    h.authorize_uri(client_id, &Pkce::generate(), Some(&h.resource_uri), Some("mcp:read"))
}

fn unconfirmed() -> Value {
    json!({ "client": null, "redirect": null })
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn the_flow_names_the_client_that_asked_for_the_sign_in() {
    let h = harness().await;
    for first_party in [true, false] {
        let id = h.client(first_party).await;
        let flow = flow_after(&h, h.get(&uri(&h, &id), None).await).await;
        assert_eq!(
            flow["oauth"],
            json!({
                "client": {
                    "client_id": id,
                    "client_name": format!("Test client {}", h.suffix),
                    "logo_uri": null,
                    "first_party": first_party,
                    "registration_source": "admin",
                    "metadata_untrusted": false,
                    "dynamically_registered": false,
                    "publisher_host": null,
                },
                "redirect": { "origin": "https://client.oauth.test", "loopback": false },
            })
        );
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn a_sign_in_without_a_client_has_no_oauth_field() {
    let h = harness().await;
    let flow = flow_for_link(&h, "https://client.oauth.test/home?client_id=x").await;
    assert_eq!(flow["return_to"], "https://client.oauth.test/home?client_id=x");
    assert!(flow.get("oauth").is_none());
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn a_forged_link_does_not_name_a_client() {
    let h = harness().await;
    let id = h.client(true).await;
    let good = format!("{ISSUER}{}", uri(&h, &id));
    assert_eq!(flow_for_link(&h, &good).await["oauth"]["client"]["client_id"], id);

    let redirect = percent_encode(CLIENT_REDIRECT);
    for forged in [
        good.replace(&redirect, &percent_encode("https://evil.test/callback")),
        good.replace(&redirect, &percent_encode(&format!("{CLIENT_REDIRECT}/"))),
        format!("{good}&client_id=other"),
        good.replace(&id, "aeg_cid_unknown"),
        format!("{ISSUER}/oauth2/authorize"),
        format!("{ISSUER}/v1/oauth/authorization-requests/aeg_f_unknown/resume"),
    ] {
        assert_ne!(forged, good);
        assert_eq!(flow_for_link(&h, &forged).await["oauth"], unconfirmed(), "{forged}");
    }
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn a_revoked_client_is_not_named() {
    let h = harness().await;
    let id = h.client(true).await;
    let link = format!("{ISSUER}{}", uri(&h, &id));
    h.engine.revoke_oauth_client(&id).await.unwrap();
    assert_eq!(flow_for_link(&h, &link).await["oauth"], unconfirmed());
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn a_native_app_returns_to_the_users_own_device() {
    let h = harness().await;
    let redirect = "http://127.0.0.1:53821/cb";
    let (id, _) = h.client_with(false, vec![redirect.to_string()], false).await;
    let link = format!("{ISSUER}{}", uri(&h, &id))
        .replace(&percent_encode(CLIENT_REDIRECT), &percent_encode(redirect));
    assert_eq!(
        flow_for_link(&h, &link).await["oauth"]["redirect"],
        json!({ "origin": "http://127.0.0.1:53821", "loopback": true })
    );
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn a_metadata_document_client_is_marked_and_never_fetched_for() {
    let docs = CimdDocs::new();
    let h = harness_cimd(&docs).await;
    let id = format!("https://app.cimd.test/client-{}.json", h.suffix);
    let mut doc = CimdDocs::default_doc(&id);
    doc["logo_uri"] = json!("https://app.cimd.test/logo.png");
    docs.publish(&id, doc);
    let request = Request::patch(format!("/v1/oauth/resources/{}", percent_encode(&h.resource_uri)))
        .header("authorization", format!("Bearer {}", h.service_token))
        .header("content-type", "application/json")
        .body(Body::from(json!({ "cimd_open": true }).to_string()))
        .unwrap();
    let resp = h.app.clone().oneshot(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Nothing has looked the client up yet, and reading the flow does not.
    let link = format!("{ISSUER}{}", uri(&h, &id));
    assert_eq!(flow_for_link(&h, &link).await["oauth"], unconfirmed());
    assert_eq!(docs.fetches(), 0);

    let flow = flow_after(&h, h.get(&uri(&h, &id), None).await).await;
    assert_eq!(
        flow["oauth"]["client"],
        json!({
            "client_id": id,
            "client_name": "CIMD app",
            "logo_uri": "https://app.cimd.test/logo.png",
            "first_party": false,
            "registration_source": "cimd",
            "metadata_untrusted": true,
            "dynamically_registered": true,
            "publisher_host": "app.cimd.test",
        })
    );
    assert_eq!(docs.fetches(), 1);
}

#[tokio::test]
#[cfg_attr(feature = "postgres", ignore = "requires a live Postgres via DATABASE_URL")]
async fn a_parked_request_names_its_client() {
    let h = harness_mode(true, |s| s).await;
    let id = h.client(true).await;
    let flow = flow_after(&h, h.get(&uri(&h, &id), None).await).await;
    let resume = flow["return_to"].as_str().unwrap().to_string();
    assert!(resume.ends_with("/resume"), "{resume}");
    assert_eq!(flow["oauth"]["client"]["client_id"], id);
    assert_eq!(flow["oauth"]["redirect"]["origin"], "https://client.oauth.test");

    // Another flow that only points at the same request learns nothing.
    assert_eq!(flow_for_link(&h, &resume).await["oauth"], unconfirmed());
}
