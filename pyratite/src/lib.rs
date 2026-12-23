pub mod dev;
mod extract;
mod remote;
mod surge;
mod traits;

#[cfg(feature = "embedded")]
mod embedded;

#[cfg(feature = "test-provider")]
mod test_provider;

#[cfg(feature = "router")]
pub mod router;

#[cfg(feature = "resource-server")]
pub mod resource;

pub use extract::{AuthRejection, AuthSession, require_header_csrf};
pub use traits::{AuthProvider, LinkSeed, RegisterRequest};

#[cfg(feature = "embedded")]
pub use embedded::{EmbeddedConfig, EmbeddedProvider};
#[cfg(feature = "embedded")]
#[doc(hidden)]
pub use embedded::check_pepper;

#[cfg(feature = "test-provider")]
pub use test_provider::{TestConfig, TestProvider};

pub use remote::{CLIENT_IP_HEADER, RemoteConfig, RemoteProvider};

pub use pyratite_engine::types::{
    AuthError, AuthMethod, BrowserSessionToken, Identity, IdentityClaims, IdentityId, IdentityLink, IdentityState,
    IssuedSession, LinkAuth, Password, PendingLogin, PendingLoginToken, ProfilePatch, Session, SessionId,
    SessionToken, Username, ValidationError,
};

#[cfg(feature = "embedded")]
pub async fn embedded(
    config: EmbeddedConfig,
) -> Result<std::sync::Arc<dyn AuthProvider>, anyhow::Error> {
    let provider = EmbeddedProvider::new(config).await?;
    Ok(std::sync::Arc::new(provider))
}

pub async fn remote(
    config: RemoteConfig,
) -> Result<std::sync::Arc<dyn AuthProvider>, anyhow::Error> {
    let provider = RemoteProvider::new(config)?;
    Ok(std::sync::Arc::new(provider))
}

#[cfg(feature = "test-provider")]
pub fn test(config: TestConfig) -> Result<std::sync::Arc<dyn AuthProvider>, anyhow::Error> {
    let provider = TestProvider::new(config)?;
    Ok(std::sync::Arc::new(provider))
}
