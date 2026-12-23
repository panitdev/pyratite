use std::sync::RwLock;

use async_trait::async_trait;
use chrono::Utc;
use tracing::warn;

use crate::traits::AuthProvider;
use crate::*;

const TEST_IDENTITY_ID: uuid::Uuid = uuid::Uuid::from_u128(0x00000000000070008000000000000007);
const TEST_DIRECTORY_ID: uuid::Uuid = uuid::Uuid::from_u128(0x00000000000070008000000000000008);
const TEST_ADDRESS_ID: uuid::Uuid = uuid::Uuid::from_u128(0x00000000000070008000000000000009);

/// Fixed development identity and its directory/address fixtures.
/// Defaults to `test-user@example.test` in a stable, non-nil open directory.
/// Override individual fields with `..TestConfig::default()`.
pub struct TestConfig {
    pub username: String,
    pub display_name: String,
    pub directory_id: uuid::Uuid,
    /// Either `open` or `managed`, as in a real directory.
    pub directory_kind: String,
    /// DNS domain used to derive the canonical address from the username.
    pub primary_domain: String,
    pub address_id: uuid::Uuid,
}

impl Default for TestConfig {
    fn default() -> Self {
        Self {
            username: "test-user".into(),
            display_name: "Test User".into(),
            directory_id: TEST_DIRECTORY_ID,
            directory_kind: "open".into(),
            primary_domain: "example.test".into(),
            address_id: TEST_ADDRESS_ID,
        }
    }
}

pub struct TestProvider {
    identity: RwLock<Identity>,
    claims: IdentityClaims,
    session_id: SessionId,
    token: SessionToken,
}

impl TestProvider {
    pub fn new(config: TestConfig) -> Result<Self, anyhow::Error> {
        let username = Username::new(&config.username)
            .map_err(|e| anyhow::anyhow!("invalid test username: {e}"))?;
        anyhow::ensure!(
            !config.directory_id.is_nil(),
            "test directory ID must not be nil"
        );
        anyhow::ensure!(
            !config.address_id.is_nil(),
            "test address ID must not be nil"
        );
        anyhow::ensure!(
            matches!(config.directory_kind.as_str(), "open" | "managed"),
            "test directory kind must be open or managed"
        );
        let invalid_domain =
            || anyhow::anyhow!("invalid test primary domain: expected a DNS domain name");
        anyhow::ensure!(!config.primary_domain.contains('%'), "{}", invalid_domain());
        let url::Host::Domain(domain) =
            url::Host::parse(&config.primary_domain).map_err(|_| invalid_domain())?
        else {
            return Err(invalid_domain());
        };
        if domain.len() > 253
            || domain.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return Err(invalid_domain());
        }
        let claims = IdentityClaims {
            directory_id: config.directory_id,
            directory_kind: config.directory_kind,
            username: username.as_str().into(),
            address: Some(format!("{username}@{}", domain.to_ascii_lowercase())),
            address_id: config.address_id,
        };

        let identity = Identity::new(
            IdentityId::from_uuid(TEST_IDENTITY_ID),
            config.directory_id,
            username,
            config.display_name,
            None,
            IdentityState::Active,
        );

        warn!(
            username = %identity.username,
            "TestProvider active -- every request is authenticated as this identity. \
             DO NOT use in production.",
        );

        Ok(Self {
            identity: RwLock::new(identity),
            claims,
            session_id: SessionId::new(),
            token: SessionToken::generate(),
        })
    }

    fn session(&self) -> Session {
        let identity = self.identity.read().unwrap().clone();
        let now = Utc::now();
        Session::new(
            self.session_id,
            identity,
            now,
            now + chrono::Duration::hours(24),
            AuthMethod::Password,
            self.claims.clone(),
        )
    }

    fn issued_session(&self) -> IssuedSession {
        IssuedSession::new(self.session(), self.token.clone())
    }
}

#[async_trait]
impl AuthProvider for TestProvider {
    async fn verify_session(&self, _token: Option<SessionToken>) -> Result<Session, AuthError> {
        Ok(self.session())
    }

    async fn revoke_session(&self, _token: &SessionToken) -> Result<(), AuthError> {
        Ok(())
    }

    async fn revoke_all_sessions(&self, _id: IdentityId) -> Result<u64, AuthError> {
        Ok(0)
    }

    async fn identity(&self, _id: IdentityId) -> Result<Identity, AuthError> {
        Ok(self.identity.read().unwrap().clone())
    }

    async fn identity_by_identifier(&self, _identifier: &str) -> Result<Identity, AuthError> {
        Ok(self.identity.read().unwrap().clone())
    }

    async fn update_profile(
        &self,
        _id: IdentityId,
        patch: ProfilePatch,
    ) -> Result<Identity, AuthError> {
        let mut identity = self.identity.write().unwrap();
        if let Some(name) = patch.display_name {
            identity.display_name = name;
        }
        if let Some(url) = patch.avatar_url {
            identity.avatar_url = url;
        }
        identity.updated_at = Utc::now();
        Ok(identity.clone())
    }

    async fn register(&self, _req: RegisterRequest) -> Result<Identity, AuthError> {
        Ok(self.identity.read().unwrap().clone())
    }

    async fn register_and_authenticate(
        &self,
        _req: RegisterRequest,
    ) -> Result<IssuedSession, AuthError> {
        Ok(self.issued_session())
    }

    async fn authenticate_password(
        &self,
        _identifier: &str,
        _password: &Password,
    ) -> Result<IssuedSession, AuthError> {
        Ok(self.issued_session())
    }

    /// `authenticate_password` never leaves a login pending here.
    async fn authenticate_totp(
        &self,
        _login: &PendingLoginToken,
        _code: &str,
    ) -> Result<IssuedSession, AuthError> {
        Err(AuthError::InvalidToken)
    }

    /// Read-only perimeter: `GET /v1/whoami` and nothing else. The
    /// identity is fixed and every request authenticates as it, so there
    /// is no credential to enter and no session to revoke — the mutating
    /// routes stay 501 rather than pretending to succeed.
    #[cfg(feature = "router")]
    fn browser_router(
        self: std::sync::Arc<Self>,
        config: crate::router::BrowserRouterConfig,
    ) -> axum::Router {
        crate::router::test_browser_router(self as std::sync::Arc<dyn AuthProvider>, config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn verify_session_always_succeeds() {
        let provider = TestProvider::new(TestConfig::default()).unwrap();
        let token = SessionToken::from_raw("aeg_s_anything_goes_here_1234").unwrap();
        let session = provider.verify_session(Some(token)).await.unwrap();
        assert_eq!(session.identity.username.as_str(), "test-user");
        assert_eq!(session.identity.display_name, "Test User");
        assert_eq!(session.identity.directory_id, TEST_DIRECTORY_ID);
        assert_eq!(session.claims.directory_id, TEST_DIRECTORY_ID);
        assert_eq!(session.claims.directory_kind, "open");
        assert_eq!(session.claims.username, "test-user");
        assert_eq!(
            session.claims.address.as_deref(),
            Some("test-user@example.test")
        );
        assert_eq!(session.claims.address_id, TEST_ADDRESS_ID);
    }

    #[tokio::test]
    async fn configured_claims_are_canonical_and_stable() {
        let config = || TestConfig {
            username: "Jane.Doe".into(),
            directory_id: uuid::Uuid::from_u128(42),
            directory_kind: "managed".into(),
            primary_domain: "Mail.Example.TEST".into(),
            address_id: uuid::Uuid::from_u128(43),
            ..TestConfig::default()
        };
        let provider = TestProvider::new(config()).unwrap();
        let original = provider.verify_session(None).await.unwrap();
        provider
            .update_profile(
                original.identity.id,
                ProfilePatch {
                    display_name: Some("Jane Doe".into()),
                    avatar_url: None,
                },
            )
            .await
            .unwrap();

        // All session-producing paths and a fresh provider keep the same fixture claims.
        let sessions = [
            original,
            provider.verify_session(None).await.unwrap(),
            provider.issued_session().session,
            TestProvider::new(config())
                .unwrap()
                .verify_session(None)
                .await
                .unwrap(),
        ];
        for session in sessions {
            assert_eq!(session.identity.directory_id, uuid::Uuid::from_u128(42));
            assert_eq!(session.claims.directory_id, session.identity.directory_id);
            assert_eq!(session.claims.directory_kind, "managed");
            assert_eq!(session.claims.username, session.identity.username.as_str());
            assert_eq!(session.claims.username, "jane.doe");
            assert_eq!(
                session.claims.address.as_deref(),
                Some("jane.doe@mail.example.test")
            );
            assert_eq!(session.claims.address_id, uuid::Uuid::from_u128(43));
        }
    }

    #[test]
    fn invalid_claim_configuration_is_rejected() {
        for primary_domain in [
            "",
            "127.0.0.1",
            "https://example.test",
            "a..test",
            "example.test.",
            "%65xample.test",
            "-example.test",
        ] {
            assert!(
                TestProvider::new(TestConfig {
                    primary_domain: primary_domain.into(),
                    ..TestConfig::default()
                })
                .is_err(),
                "{primary_domain}"
            );
        }
        for config in [
            TestConfig {
                directory_id: uuid::Uuid::nil(),
                ..TestConfig::default()
            },
            TestConfig {
                address_id: uuid::Uuid::nil(),
                ..TestConfig::default()
            },
            TestConfig {
                directory_kind: "unknown".into(),
                ..TestConfig::default()
            },
        ] {
            assert!(TestProvider::new(config).is_err());
        }
    }

    #[tokio::test]
    async fn update_profile_persists() {
        let provider = TestProvider::new(TestConfig::default()).unwrap();
        let id = provider.identity.read().unwrap().id;

        let patch = ProfilePatch {
            display_name: Some("New Name".into()),
            avatar_url: None,
        };
        let updated = provider.update_profile(id, patch).await.unwrap();
        assert_eq!(updated.display_name, "New Name");

        let token = SessionToken::from_raw("aeg_s_anything_goes_here_1234").unwrap();
        let session = provider.verify_session(Some(token)).await.unwrap();
        assert_eq!(session.identity.display_name, "New Name");
    }

    #[test]
    fn identity_id_is_fixed() {
        let provider = TestProvider::new(TestConfig::default()).unwrap();
        assert_eq!(
            provider.identity.read().unwrap().id.into_uuid(),
            TEST_IDENTITY_ID
        );
    }
}
