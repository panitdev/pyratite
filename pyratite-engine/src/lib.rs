pub mod credential;
pub mod db;
pub mod schema;

/// A disposable database per test, shared with the integration tests.
#[cfg(test)]
#[path = "../tests/support/test_db.rs"]
mod test_db;
pub mod types;

pub mod audit;
pub mod oauth;
mod browser_mutation;
mod browser_session;
pub use browser_session::{BrowserAccountList, IssuedBrowserSession};

mod counter;
mod crypto;
mod direct_login;
pub use direct_login::DirectCaller;
mod factor;
mod flow;
pub use flow::{FLOW_TTL_MINUTES, FlowInfo};
mod login_completion;
pub use login_completion::{CompletedLogin, PassphraseProof, PasswordProof, VerifiedLogin};
mod directory;
pub use directory::{Directory, DEFAULT_DIRECTORY_ID};
mod domain;
pub use domain::{DirectoryDomain, Domain};
mod identity;
mod identifier;
pub use identifier::ResolvedIdentifier;
mod link;
mod models;
#[cfg(feature = "postgres")]
mod pg_tls;
mod service;
mod session;

pub use factor::{FactorStatus, TotpEnrollment, totp_code_required};

use std::time::Duration;

use diesel_migrations::{embed_migrations, EmbeddedMigrations};
use secrecy::{ExposeSecret, SecretString};

pub use counter::WindowCount;
pub use types::*;

#[cfg(all(feature = "postgres", feature = "sqlite"))]
compile_error!(
    "pyratite-engine: enable exactly one storage backend, `postgres` or `sqlite`, not both \
     (for sqlite, build with `--no-default-features --features sqlite`)"
);
#[cfg(not(any(feature = "postgres", feature = "sqlite")))]
compile_error!("pyratite-engine: enable a storage backend, `postgres` or `sqlite`");

/// The schema migrations for the compiled backend. Each backend has its own
/// folder; a schema change needs a migration in both.
#[cfg(feature = "postgres")]
pub const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/postgres");
#[cfg(feature = "sqlite")]
pub const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/sqlite");

pub struct EngineConfig {
    pub database_url: SecretString,
    pub pepper: PepperConfig,
    pub session_ttl: Duration,
}

/// The peppers, by version. [`Engine::new`] uses them as given and does not
/// check them: a caller that opens the engine directly must refuse empty and
/// published values itself, as `pyratite::EmbeddedProvider` does.
pub struct PepperConfig {
    pub current_version: u8,
    pub peppers: std::collections::HashMap<u8, SecretString>,
}

pub struct Engine {
    #[cfg(feature = "sqlite")]
    counters: std::sync::Mutex<counter::MemoryCounters>,
    pool: db::DbPool,
    database_url: String,
    pepper: PepperConfig,
    session_ttl: Duration,
    /// The global dynamic-client-registration switch, as the authorization
    /// server mounted on this engine was configured. See
    /// [`oauth::EligibilityPolicy`]. Off until the AS says otherwise.
    dynamic_clients_enabled: std::sync::atomic::AtomicBool,
}

impl Engine {
    /// Sets the global DCR switch the eligibility rule consults. It is a
    /// kill switch: while off, dynamically registered clients are ineligible
    /// everywhere, whatever any resource's own opt-in says.
    pub fn set_dynamic_clients_enabled(&self, enabled: bool) {
        self.dynamic_clients_enabled
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
    }

    /// The policy inputs that are deployment-wide rather than per resource.
    pub fn eligibility_policy(&self) -> oauth::EligibilityPolicy {
        oauth::EligibilityPolicy {
            dynamic_clients_enabled: self
                .dynamic_clients_enabled
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    pub async fn new(config: EngineConfig) -> Result<Self, anyhow::Error> {
        let db_url = config.database_url.expose_secret().to_string();
        db::check_database_url(&db_url)?;
        let pool = db::build_pool(&db_url)?;

        Ok(Self {
            #[cfg(feature = "sqlite")]
            counters: Default::default(),
            pool,
            database_url: db_url,
            pepper: config.pepper,
            session_ttl: config.session_ttl,
            dynamic_clients_enabled: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub async fn run_migrations(&self) -> Result<(), anyhow::Error> {
        db::run_migrations(self.database_url.clone()).await
    }

    pub(crate) async fn conn(
        &self,
    ) -> Result<db::PooledConn, AuthError> {
        self.pool
            .get()
            .await
            .map_err(|e| AuthError::Internal(anyhow::anyhow!("pool error: {e}")))
    }
}
