//! The app behind a login flow, for `GET /v1/flows/{id}`.
//!
//! A login flow stores only where it returns to. When that is an authorization
//! request, the sign-in page has to say which app is asking, before there is a
//! session and so before there can be a consent flow. A first-party client
//! never gets a consent flow at all.
//!
//! `return_to` is not proof of anything: `GET /v1/login` checks its origin
//! only, so anyone can write a link that names any client and redirect URI.
//! The client is looked up again here and its redirect URI matched exactly, as
//! `/oauth2/authorize` does.

use axum::extract::Query;
use pyratite_engine::AuthError;
use pyratite_engine::oauth::{RedirectDestination, RegistrationSource, redirect_destination};
use serde::Serialize;

use super::AsState;
use super::authorize::AuthorizeQuery;

/// `client` and `redirect` are both null when the flow continues an
/// authorization request whose client could not be confirmed. The UI must be
/// able to tell that from a sign-in that involves no OAuth client, for which
/// there is no `LoginOauth`.
#[derive(Debug, Default, Serialize)]
pub(crate) struct LoginOauth {
    client: Option<LoginClient>,
    redirect: Option<RedirectDestination>,
}

/// Logo URLs are metadata only. Loading an image directly would reveal a
/// visit to its host before sign-in. The UI should use its own image cache.
#[derive(Debug, Serialize)]
struct LoginClient {
    client_id: String,
    client_name: String,
    logo_uri: Option<String>,
    first_party: bool,
    registration_source: &'static str,
    /// The UI must not present a self-declared name as verified.
    metadata_untrusted: bool,
    /// Deprecated alias for metadata_untrusted.
    dynamically_registered: bool,
    publisher_host: Option<String>,
}

/// `None` when `return_to` is not an authorization request of this server.
pub(crate) async fn login_oauth(
    state: &AsState,
    flow_id: &str,
    return_to: &str,
) -> Result<Option<LoginOauth>, AuthError> {
    let Some(path) = own_path(state, return_to) else {
        return Ok(None);
    };
    let query = if path == "/oauth2/authorize" {
        // The extractor `/oauth2/authorize` uses, so a request it would refuse
        // (a parameter given twice, say) names no client here either.
        return_to
            .parse()
            .ok()
            .and_then(|uri| Query::<AuthorizeQuery>::try_from_uri(&uri).ok())
            .map(|Query(query)| query)
    } else if path.starts_with("/v1/oauth/authorization-requests/") && path.ends_with("/resume") {
        // The parked request is found by the flow reserved for it, not by the
        // ID in the URL, which anyone could have put there.
        state
            .engine
            .chooser_request_for_login(flow_id)
            .await?
            .and_then(|payload| serde_json::from_value(payload).ok())
    } else {
        return Ok(None);
    };

    let request = query.and_then(|q| q.client_id.zip(q.redirect_uri));
    let Some((client_id, redirect_uri)) = request else {
        return Ok(Some(LoginOauth::default()));
    };
    let Some((client, redirect_uris)) = find_client(state, &client_id).await? else {
        return Ok(Some(LoginOauth::default()));
    };
    // Exact match, as at `/oauth2/authorize`.
    if !redirect_uris.contains(&redirect_uri) {
        return Ok(Some(LoginOauth::default()));
    }
    Ok(Some(match redirect_destination(&redirect_uri) {
        Some(redirect) => LoginOauth {
            client: Some(client),
            redirect: Some(redirect),
        },
        None => LoginOauth::default(),
    }))
}

/// The path of a URL on the issuer's origin.
fn own_path(state: &AsState, url: &str) -> Option<String> {
    let url = url::Url::parse(url).ok()?;
    let issuer = url::Url::parse(state.issuer()).ok()?;
    (url.origin() == issuer.origin()).then(|| url.path().to_string())
}

/// The client and its registered redirect URIs.
///
/// A CIMD client's document is never fetched from here: a sign-in page should
/// not wait on another host, nor should reading a flow make this server send
/// requests. `/oauth2/authorize` has normally just cached it. Otherwise the
/// row left by an earlier consent is used, if there is one.
async fn find_client(
    state: &AsState,
    client_id: &str,
) -> Result<Option<(LoginClient, Vec<String>)>, AuthError> {
    if client_id.starts_with("https://")
        && let Some(cached) = state.cimd.cached(client_id)
    {
        let Ok(metadata) = cached else {
            return Ok(None);
        };
        // A revoked client stays revoked, whatever its document says.
        if state.engine.cimd_client_is_revoked(client_id).await? == Some(true) {
            return Ok(None);
        }
        let client = LoginClient {
            publisher_host: metadata.publisher_host(),
            client_id: metadata.client_id,
            client_name: metadata.client_name,
            logo_uri: metadata.logo_uri,
            first_party: false,
            registration_source: RegistrationSource::Cimd.as_str(),
            metadata_untrusted: RegistrationSource::Cimd.metadata_is_untrusted(),
            dynamically_registered: RegistrationSource::Cimd.metadata_is_untrusted(),
        };
        return Ok(Some((client, metadata.redirect_uris)));
    }
    let client = match state.engine.get_oauth_client(client_id).await {
        Ok(client) => client,
        Err(AuthError::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok(Some((
        LoginClient {
            publisher_host: client.cimd_publisher_host(),
            client_id: client.client_id,
            client_name: client.client_name,
            logo_uri: client.logo_uri,
            first_party: client.first_party,
            registration_source: client.registration_source.as_str(),
            metadata_untrusted: client.registration_source.metadata_is_untrusted(),
            dynamically_registered: client.registration_source.metadata_is_untrusted(),
        },
        client.redirect_uris,
    )))
}
