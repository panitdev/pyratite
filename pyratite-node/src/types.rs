//! JS mirrors of the trusted API's types.
//!
//! Field names and value formats follow the service API's JSON, which
//! `@pyratite/client` types: snake_case names, UUIDs and ISO 8601 times as
//! strings. A value read from the addon and one read from a server look the
//! same, so app code can move between the two. `npm/node/test/types.ts`
//! fails to compile if the generated typings drift from `@pyratite/client`'s.

use chrono::{DateTime, SecondsFormat, Utc};
use napi::bindgen_prelude::Null;
use napi::Either;
use napi_derive::napi;

fn time(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// A value the service API sends as `null` when absent. A plain `Option`
/// field would reach JS as `undefined`.
pub type Nullable<T> = Either<T, Null>;

fn nullable<T>(value: Option<T>) -> Nullable<T> {
    match value {
        Some(value) => Either::A(value),
        None => Either::B(Null),
    }
}

#[napi(object)]
pub struct Identity {
    pub id: String,
    #[napi(js_name = "directory_id")]
    pub directory_id: String,
    pub username: String,
    #[napi(js_name = "display_name")]
    pub display_name: String,
    #[napi(js_name = "avatar_url")]
    pub avatar_url: Nullable<String>,
    /// `"active"` or `"disabled"`.
    #[napi(ts_type = "'active' | 'disabled'")]
    pub state: String,
    #[napi(js_name = "created_at")]
    pub created_at: String,
    #[napi(js_name = "updated_at")]
    pub updated_at: String,
}

impl From<pyratite::Identity> for Identity {
    fn from(identity: pyratite::Identity) -> Self {
        Self {
            id: identity.id.to_string(),
            directory_id: identity.directory_id.to_string(),
            username: identity.username.as_str().to_string(),
            display_name: identity.display_name,
            avatar_url: nullable(identity.avatar_url.map(String::from)),
            state: identity.state.to_string(),
            created_at: time(identity.created_at),
            updated_at: time(identity.updated_at),
        }
    }
}

/// A password login that waits for a TOTP code: `pendingLogin` on a
/// `totp_required` error. Pass `login_token` to `authenticateTotp`.
#[napi(object)]
#[derive(Clone, PartialEq, Eq)]
pub struct PendingLogin {
    #[napi(js_name = "login_token")]
    pub login_token: String,
    #[napi(js_name = "expires_at")]
    pub expires_at: String,
}

impl From<&pyratite::PendingLogin> for PendingLogin {
    fn from(login: &pyratite::PendingLogin) -> Self {
        Self {
            login_token: login.token.expose_secret().to_string(),
            expires_at: time(login.expires_at),
        }
    }
}

impl std::fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingLogin")
            .field("login_token", &"***")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// A session, with its directory and address claims at the top level, as
/// the service API flattens them.
#[napi(object)]
pub struct Session {
    pub id: String,
    pub identity: Identity,
    #[napi(js_name = "issued_at")]
    pub issued_at: String,
    #[napi(js_name = "expires_at")]
    pub expires_at: String,
    /// `"password"`, `"external"`, or a method a newer engine added.
    #[napi(js_name = "authenticated_via", ts_type = "'password' | 'external' | (string & {})")]
    pub authenticated_via: String,
    #[napi(js_name = "directory_id")]
    pub directory_id: String,
    /// `"open"` or `"managed"`.
    #[napi(js_name = "directory_kind", ts_type = "'open' | 'managed'")]
    pub directory_kind: String,
    pub username: String,
    /// The canonical address, or `null` until the directory has a domain.
    pub address: Nullable<String>,
    #[napi(js_name = "address_id")]
    pub address_id: String,
}

impl From<pyratite::Session> for Session {
    fn from(session: pyratite::Session) -> Self {
        Self {
            id: session.id.to_string(),
            identity: session.identity.into(),
            issued_at: time(session.issued_at),
            expires_at: time(session.expires_at),
            authenticated_via: session.authenticated_via.into(),
            directory_id: session.claims.directory_id.to_string(),
            directory_kind: session.claims.directory_kind,
            username: session.claims.username,
            address: nullable(session.claims.address),
            address_id: session.claims.address_id.to_string(),
        }
    }
}

/// A new session and its token. The token is the only copy: Pyratite
/// stores its hash.
#[napi(object)]
pub struct IssuedSession {
    pub session: Session,
    pub token: String,
}

impl From<pyratite::IssuedSession> for IssuedSession {
    fn from(issued: pyratite::IssuedSession) -> Self {
        Self {
            token: issued.token.expose_secret().to_string(),
            session: issued.session.into(),
        }
    }
}

/// A sign-in through an external link. `created` is true when it made the
/// identity.
#[napi(object)]
pub struct LinkAuth {
    pub issued: IssuedSession,
    pub created: bool,
}

impl From<pyratite::LinkAuth> for LinkAuth {
    fn from(auth: pyratite::LinkAuth) -> Self {
        Self {
            issued: auth.issued.into(),
            created: auth.created,
        }
    }
}

#[napi(object)]
pub struct IdentityLink {
    pub provider: String,
    pub subject: String,
    #[napi(js_name = "identity_id")]
    pub identity_id: String,
    /// When the link was verified, or `null` for a pending claim, which
    /// authenticates nobody.
    #[napi(js_name = "verified_at")]
    pub verified_at: Nullable<String>,
    #[napi(js_name = "linked_at")]
    pub linked_at: String,
}

impl From<pyratite::IdentityLink> for IdentityLink {
    fn from(link: pyratite::IdentityLink) -> Self {
        Self {
            provider: link.provider,
            subject: link.subject,
            identity_id: link.identity_id.to_string(),
            verified_at: nullable(link.verified_at.map(time)),
            linked_at: time(link.linked_at),
        }
    }
}

/// A browser credential resolved to one of its accounts.
#[napi(object)]
pub struct BrowserSession {
    #[napi(js_name = "account_id")]
    pub account_id: String,
    pub session: Session,
}

/// A profile change. An absent field is left as it is; `avatar_url: null`
/// clears the avatar.
#[napi(object)]
pub struct ProfilePatch {
    #[napi(js_name = "display_name")]
    pub display_name: Option<String>,
    #[napi(js_name = "avatar_url")]
    pub avatar_url: Option<Either<String, Null>>,
}

impl ProfilePatch {
    pub fn into_pyratite(self) -> Result<pyratite::ProfilePatch, pyratite::AuthError> {
        let avatar_url = match self.avatar_url {
            None => None,
            Some(Either::B(Null)) => Some(None),
            Some(Either::A(raw)) => Some(Some(url::Url::parse(&raw).map_err(|_| {
                validation("avatar_url", "must be an absolute URL")
            })?)),
        };
        Ok(pyratite::ProfilePatch {
            display_name: self.display_name,
            avatar_url,
        })
    }
}

/// A trusted registration: `identifier` is a bare name or `local@domain`.
#[napi(object)]
pub struct RegisterRequest {
    pub identifier: String,
    pub password: String,
    #[napi(js_name = "display_name")]
    pub display_name: String,
}

impl RegisterRequest {
    pub fn into_pyratite(self) -> Result<pyratite::RegisterRequest, pyratite::AuthError> {
        Ok(pyratite::RegisterRequest {
            identifier: self.identifier,
            password: password(self.password)?,
            display_name: self.display_name,
        })
    }
}

/// The identity to create when an external link resolves to nobody.
#[napi(object)]
pub struct LinkSeed {
    pub identifier: String,
    #[napi(js_name = "display_name")]
    pub display_name: String,
}

impl From<LinkSeed> for pyratite::LinkSeed {
    fn from(seed: LinkSeed) -> Self {
        Self {
            identifier: seed.identifier,
            display_name: seed.display_name,
        }
    }
}

/// A password from JS, a `SecretString` from here on.
pub fn password(raw: String) -> Result<pyratite::Password, pyratite::AuthError> {
    pyratite::Password::new(raw.into())
        .map_err(|e| pyratite::AuthError::Validation(pyratite::ValidationError::Password(e)))
}

pub fn identity_id(raw: &str) -> Result<pyratite::IdentityId, pyratite::AuthError> {
    uuid::Uuid::parse_str(raw)
        .map(pyratite::IdentityId::from_uuid)
        .map_err(|_| validation("identity_id", "must be a UUID"))
}

pub fn validation(field: &'static str, message: &str) -> pyratite::AuthError {
    pyratite::AuthError::Validation(pyratite::ValidationError::Field {
        field,
        message: message.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_patch_keeps_absent_apart_from_null() {
        let keep = ProfilePatch {
            display_name: None,
            avatar_url: None,
        }
        .into_pyratite()
        .unwrap();
        assert_eq!(keep.avatar_url, None);

        let clear = ProfilePatch {
            display_name: Some("Alice".into()),
            avatar_url: Some(Either::B(Null)),
        }
        .into_pyratite()
        .unwrap();
        assert_eq!(clear.avatar_url, Some(None));
        assert_eq!(clear.display_name.as_deref(), Some("Alice"));

        let set = ProfilePatch {
            display_name: None,
            avatar_url: Some(Either::A("https://example.com/a.png".into())),
        }
        .into_pyratite()
        .unwrap();
        assert_eq!(
            set.avatar_url.unwrap().unwrap().as_str(),
            "https://example.com/a.png"
        );

        let bad = ProfilePatch {
            display_name: None,
            avatar_url: Some(Either::A("not a url".into())),
        }
        .into_pyratite();
        assert!(matches!(bad, Err(pyratite::AuthError::Validation(_))));
    }

    #[test]
    fn weak_passwords_and_bad_ids_are_validation_errors() {
        assert!(matches!(
            password("short".into()),
            Err(pyratite::AuthError::Validation(_))
        ));
        assert!(password("correct horse battery".into()).is_ok());
        assert!(matches!(
            identity_id("nope"),
            Err(pyratite::AuthError::Validation(_))
        ));
        let id = uuid::Uuid::new_v4();
        assert_eq!(*identity_id(&id.to_string()).unwrap().as_uuid(), id);
    }
}
