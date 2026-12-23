use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Once};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use pyratite_engine::Engine;

use super::client_ip::Client;
use crate::AuthError;

/// Perimeter policy: composes keys from `(scope, action, client,
/// username)` and decides the verdict. Sits in front of the engine's neutral counter store,
/// which knows nothing about IPs, actions, or thresholds.
#[async_trait]
pub trait RateLimiter: Send + Sync {
    /// Count an attempt before it is carried out, or refuse it. `username`
    /// names the account the attempt is for, whether or not it exists. An
    /// unknown client must not mean that there is no limit.
    async fn check(
        &self,
        scope: &str,
        action: &str,
        client: Client,
        username: Option<&str>,
    ) -> Result<Charge, AuthError>;

    /// Take back one attempt that turned out not to count, such as a correct
    /// password. One that is never refunded, for example because its request
    /// was cancelled, stays counted until its window ends. The default keeps
    /// every attempt counted.
    async fn refund(&self, _charge: Charge) {}
}

/// What one accepted [`RateLimiter::check`] counted. A limiter without
/// refunds returns `Charge::default()`.
#[derive(Debug, Default)]
pub struct Charge(Vec<Counted>);

#[derive(Debug)]
struct Counted {
    key: String,
    window: Duration,
    window_start: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug)]
pub struct RateLimitPolicy {
    pub window: Duration,
    pub max_attempts: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct RateLimitConfig {
    /// Failed passwords for one account from one address.
    pub authenticate: RateLimitPolicy,
    /// Failed passwords from one address, whatever the account.
    pub authenticate_address: RateLimitPolicy,
    /// Failed passwords for one account, whatever the address.
    pub authenticate_account: RateLimitPolicy,
    /// Failed passphrases, for login or recovery, for one account from one
    /// address. There is no limit per account alone: passphrases are generated
    /// with about 77 bits of entropy, so it would protect nothing and let
    /// others keep a user from recovering the account.
    pub recover: RateLimitPolicy,
    /// Failed passphrases from one address, whatever the account.
    pub recover_address: RateLimitPolicy,
    /// Account settings that ask for a password, passphrase or code: per
    /// identity and per address, successes included.
    pub step_up: RateLimitPolicy,
    pub register: RateLimitPolicy,
    /// Login, authorization and consent flows started per address. Each is
    /// stored until it expires, and nobody has to be signed in to start one.
    pub flow_start: RateLimitPolicy,
    /// Submitted login flow steps per address, successes included.
    pub flow_submit: RateLimitPolicy,
    /// RFC 7591 dynamic client registration. Unauthenticated by
    /// specification, so this is the only thing between an open endpoint and
    /// an attacker filling the client table.
    pub oauth_register: RateLimitPolicy,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        let per = |minutes: u64, max_attempts| RateLimitPolicy {
            window: Duration::from_secs(minutes * 60),
            max_attempts,
        };
        Self {
            authenticate: per(15, 10),
            authenticate_address: per(15, 50),
            authenticate_account: per(15, 50),
            recover: per(15, 10),
            recover_address: per(15, 20),
            step_up: per(15, 10),
            register: per(60, 5),
            flow_start: per(10, 300),
            flow_submit: per(10, 600),
            oauth_register: per(60, 10),
        }
    }
}

/// Requests whose client address is not known share one limit, or one for each
/// service that sends them, this many times the limit of an address. It may
/// have to carry the normal traffic of a whole application.
const UNKNOWN_ADDRESS_FACTOR: u32 = 20;

/// What a client address is counted as. An IPv6 client commonly has a whole
/// /64 to choose addresses from.
fn address_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("{}/64", Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64)),
    }
}

fn warn_unknown_address() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        tracing::warn!(
            "a request came without a client address: such requests share one rate \
             limit. Serve with `into_make_service_with_connect_info::<SocketAddr>()`, pass \
             `remoteAddress` in Node, or send X-Pyratite-Client-IP from a service"
        );
    });
}

/// The limits on one action, each absent when it has none.
#[derive(Default)]
struct Limits {
    address: Option<RateLimitPolicy>,
    /// Per account and address together.
    pair: Option<RateLimitPolicy>,
    account: Option<RateLimitPolicy>,
}

/// Fixed-window policy over `Engine::bump_and_count`. PostgreSQL shares
/// counters across instances. SQLite keeps them in memory per engine.
///
/// An attempt is counted per address, then per account and address, then per
/// account, and the first limit reached refuses it. A refused attempt counts
/// nowhere, so an address that has used up its share of an account's limit
/// cannot use up the rest. IPv6 addresses count per /64.
pub struct EngineRateLimiter {
    engine: Arc<Engine>,
    config: RateLimitConfig,
    /// The window in which the limit for unknown addresses was last reported
    /// as used up.
    reported_window: AtomicI64,
}

impl EngineRateLimiter {
    pub fn new(engine: Arc<Engine>, config: RateLimitConfig) -> Self {
        Self {
            engine,
            config,
            reported_window: AtomicI64::new(0),
        }
    }

    fn limits_for(&self, action: &str) -> Limits {
        let config = &self.config;
        let each = |policy| Limits {
            address: Some(policy),
            pair: None,
            account: Some(policy),
        };
        match action {
            "authenticate" => Limits {
                address: Some(config.authenticate_address),
                pair: Some(config.authenticate),
                account: Some(config.authenticate_account),
            },
            "recover" => Limits {
                address: Some(config.recover_address),
                pair: Some(config.recover),
                account: None,
            },
            "step_up" => each(config.step_up),
            "register" => each(config.register),
            "flow_start" => each(config.flow_start),
            "flow_submit" => each(config.flow_submit),
            "oauth_register" => each(config.oauth_register),
            _ => Limits::default(),
        }
    }

    /// Says once per window that the limit for unknown addresses is used up.
    fn report_unknown_limit(&self, charge: &Charge) {
        // The address comes first, so it refused the attempt if it is alone.
        if let [counted] = charge.0.as_slice() {
            let window = counted.window_start.timestamp();
            if self.reported_window.fetch_max(window, Ordering::Relaxed) < window {
                tracing::warn!(
                    "requests without a client address have used up their shared rate limit; \
                     more are refused until its window ends"
                );
            }
        }
    }

    async fn bump(
        &self,
        charge: &mut Charge,
        key: String,
        policy: RateLimitPolicy,
    ) -> Result<(), AuthError> {
        let window_count = self.engine.bump_and_count(&key, policy.window).await?;
        charge.0.push(Counted {
            key,
            window: policy.window,
            window_start: window_count.window_start,
        });
        if window_count.count > policy.max_attempts {
            let elapsed = Utc::now()
                .signed_duration_since(window_count.window_start)
                .to_std()
                .unwrap_or_default();
            let retry_after = policy.window.saturating_sub(elapsed);
            return Err(AuthError::RateLimited { retry_after });
        }
        Ok(())
    }
}

#[async_trait]
impl RateLimiter for EngineRateLimiter {
    async fn check(
        &self,
        scope: &str,
        action: &str,
        client: Client,
        username: Option<&str>,
    ) -> Result<Charge, AuthError> {
        let limits = self.limits_for(action);
        let mut keys = Vec::with_capacity(3);
        let (address, known) = match client {
            Client::Ip(ip) => (address_key(ip), true),
            Client::Unknown { service: None } => ("unknown".to_string(), false),
            Client::Unknown { service: Some(id) } => (format!("unknown|{id}"), false),
        };
        if let Some(mut policy) = limits.address {
            if !known {
                warn_unknown_address();
                policy.max_attempts = policy.max_attempts.saturating_mul(UNKNOWN_ADDRESS_FACTOR);
            }
            keys.push((format!("{scope}|{action}|ip|{address}"), policy));
        }
        if let (true, Some(username), Some(policy)) = (known, username, limits.pair) {
            keys.push((format!("{scope}|{action}|user-ip|{username}|{address}"), policy));
        }
        if let (Some(username), Some(policy)) = (username, limits.account) {
            keys.push((format!("{scope}|{action}|user|{username}"), policy));
        }

        let mut charge = Charge::default();
        for (key, policy) in keys {
            if let Err(error) = self.bump(&mut charge, key, policy).await {
                if !known && matches!(error, AuthError::RateLimited { .. }) {
                    self.report_unknown_limit(&charge);
                }
                self.refund(charge).await;
                return Err(error);
            }
        }
        Ok(charge)
    }

    async fn refund(&self, charge: Charge) {
        for counted in charge.0 {
            // The attempt is already decided, and too high a count is the
            // safe side to fail on.
            if let Err(error) = self
                .engine
                .refund_count(&counted.key, counted.window, counted.window_start)
                .await
            {
                tracing::warn!(%error, "could not refund a rate-limit count");
            }
        }
    }
}

#[deprecated(note = "use EngineRateLimiter")]
pub type PostgresRateLimiter = EngineRateLimiter;
