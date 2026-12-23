use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use pyratite_engine::Engine;

use crate::AuthError;

/// Perimeter policy: composes keys from `(scope, action, ip, username)` and
/// decides the verdict. Sits in front of the engine's neutral counter store,
/// which knows nothing about IPs, actions, or thresholds.
#[async_trait]
pub trait RateLimiter: Send + Sync {
    /// Count an attempt before it is carried out, or refuse it. `username`
    /// names the account the attempt is for, whether or not it exists.
    async fn check(
        &self,
        scope: &str,
        action: &str,
        ip: Option<IpAddr>,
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
            flow_submit: per(10, 600),
            oauth_register: per(60, 10),
        }
    }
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
/// cannot use up the rest.
pub struct EngineRateLimiter {
    engine: Arc<Engine>,
    config: RateLimitConfig,
}

impl EngineRateLimiter {
    pub fn new(engine: Arc<Engine>, config: RateLimitConfig) -> Self {
        Self { engine, config }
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
            "flow_submit" => each(config.flow_submit),
            "oauth_register" => each(config.oauth_register),
            _ => Limits::default(),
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
        ip: Option<IpAddr>,
        username: Option<&str>,
    ) -> Result<Charge, AuthError> {
        let limits = self.limits_for(action);
        let mut keys = Vec::with_capacity(3);
        if let (Some(ip), Some(policy)) = (ip, limits.address) {
            keys.push((format!("{scope}|{action}|ip|{ip}"), policy));
        }
        if let (Some(ip), Some(username), Some(policy)) = (ip, username, limits.pair) {
            keys.push((format!("{scope}|{action}|user-ip|{username}|{ip}"), policy));
        }
        if let (Some(username), Some(policy)) = (username, limits.account) {
            keys.push((format!("{scope}|{action}|user|{username}"), policy));
        }

        let mut charge = Charge::default();
        for (key, policy) in keys {
            if let Err(error) = self.bump(&mut charge, key, policy).await {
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
