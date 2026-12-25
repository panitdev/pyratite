use chrono::Utc;
use crate::db::ToDb;
use diesel::prelude::*;
use diesel_async::{RunQueryDsl, scoped_futures::ScopedFutureExt};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::models::{IdentityRow, LoginFlowRow};
use crate::schema::{
    browser_session as browser, browser_session_account as member, credential_totp, identity,
    login_flow, session,
};
use crate::*;

pub(crate) fn credential_version(hash: &str) -> Vec<u8> {
    Sha256::digest(hash.as_bytes()).to_vec()
}

pub struct PasswordProof {
    pub(crate) id: IdentityId,
    pub(crate) version: Vec<u8>,
}

pub struct PassphraseProof {
    pub(crate) id: IdentityId,
    pub(crate) version: Vec<u8>,
    /// The password at the time, if any. Setting a new one ends logins in
    /// progress, whichever credential they use.
    pub(crate) password_version: Option<Vec<u8>>,
}

/// Evidence verified by the credential-entry handler before finishing this flow.
pub enum VerifiedLogin {
    Password(PasswordProof),
    Totp(IdentityId, String),
    Passphrase(PassphraseProof),
    Recover(PassphraseProof, Password),
    Register(RegisterRequest),
}

impl VerifiedLogin {
    fn identity_id(&self) -> Option<IdentityId> {
        match self {
            Self::Password(proof) => Some(proof.id),
            Self::Totp(id, _) => Some(*id),
            Self::Passphrase(proof) | Self::Recover(proof, _) => Some(proof.id),
            Self::Register(_) => None,
        }
    }
}

pub struct CompletedLogin {
    pub factor_status: FactorStatus,
    pub adopted_legacy: bool,
    pub issued: IssuedSession,
    pub account_id: Option<Uuid>,
    /// Set for every multi-account login: completing one replaces the browser
    /// token, so the browser must store this one to stay signed in.
    pub browser_cookie: Option<IssuedBrowserSession>,
}

/// A failed TOTP check must count before another request can lock this flow.
/// Roll back any browser changes to a savepoint, keeping the flow lock until
/// the outer transaction commits the failure.
async fn login_attempt<'a>(
    conn: &mut crate::db::DbConn,
    id: &'a str,
    csrf: &'a str,
    totp: bool,
    complete: impl for<'r> FnOnce(
        &'r mut crate::db::DbConn,
        LoginFlowRow,
    ) -> diesel_async::scoped_futures::ScopedBoxFuture<'a, 'r, Result<CompletedLogin, AuthError>>
    + Send + 'a,
) -> Result<CompletedLogin, AuthError> {
    crate::db::transaction(conn, |conn| {
        async move {
            let flow = crate::db::lock!(for_update, login_flow::table
                .find(id)
                .select(LoginFlowRow::as_select())
                )
                .first(conn)
                .await
                .optional()?
                .ok_or(AuthError::InvalidToken)?;
            if flow.csrf_token != csrf {
                return Err(AuthError::Forbidden);
            }
            if flow.expires_at <= Utc::now() || flow.attempts >= crate::flow::FLOW_MAX_ATTEMPTS
            {
                return Err(AuthError::SessionExpired);
            }
            if !totp {
                return complete(conn, flow).await.map(Ok);
            }
            match crate::db::transaction(conn, |conn| complete(conn, flow)).await {
                Err(AuthError::InvalidCredentials) => {
                    Engine::record_flow_error_conn(conn, id, "invalid_totp").await?;
                    Ok(Err(AuthError::InvalidCredentials))
                }
                result => result.map(Ok),
            }
        }
        .scope_boxed()
    })
    .await?
}

impl Engine {
    /// Verifies and completes a login flow in one transaction.
    ///
    /// A multi-account login also gives the browser session a new token in
    /// that transaction. `token` stops working at commit, except that
    /// [`Engine::logout_browser`] accepts it a little longer; a login that
    /// fails leaves it valid. The browser session keeps
    /// its ID, so its accounts, and flows other tabs started, stay with it.
    pub async fn finish_login_flow(
        &self,
        id: &str,
        csrf: &str,
        token: Option<&BrowserSessionToken>,
        legacy: Option<&SessionToken>,
        multi_account: bool,
        verified: VerifiedLogin,
        audit_action: &str,
        audit_detail: Option<serde_json::Value>,
    ) -> Result<CompletedLogin, AuthError> {
        let password_hash = match &verified {
            VerifiedLogin::Register(req) => Some(self.hash_password(&req.password)?),
            VerifiedLogin::Recover(_, password) => Some(self.hash_password(password)?),
            _ => None,
        };
        let ttl = self.session_ttl;
        let totp = matches!(verified, VerifiedLogin::Totp(..));
        login_attempt(&mut *self.conn().await?, id, csrf, totp, |conn, flow| {
            async move {
                let correct_step = match &verified {
                    VerifiedLogin::Totp(identity, _) => {
                        flow.state == "awaiting_totp"
                            && flow.identity_id.as_ref() == Some(identity.as_uuid())
                    }
                    _ => flow.state == "created",
                };
                if !correct_step {
                    return Err(AuthError::InvalidToken);
                }
                let token = crate::browser_session::flow_token(conn, &flow, token).await?;
                let bound_username = flow.username.as_deref().ok_or(AuthError::InvalidToken)?;
                let mut browser_cookie = None;
                let browser_id = match (flow.login_intent.as_str(), flow.bound_browser_id, token) {
                    ("legacy", None, None) => None,
                    ("sign_in" | "add_account", Some(bound), Some(token)) if multi_account => {
                        let locked = crate::db::lock!(for_update, browser::table
                            .find(bound.db())
                            .filter(browser::token_hash.eq(token.hash()))
                            .filter(browser::revoked_at.is_null())
                            .filter(browser::expires_at.gt(Utc::now()))
                            .select((
                                browser::id,
                                browser::provisional,
                                browser::expires_at,
                                browser::issued_at,
                            ))
                            )
                            .first::<(Uuid, bool, chrono::DateTime<Utc>, chrono::DateTime<Utc>)>(
                                conn,
                            )
                            .await
                            .optional()?
                            .ok_or(AuthError::InvalidToken)?;
                        let (id, provisional, expiry, issued_at) = locked;
                        if expiry <= Utc::now() {
                            return Err(AuthError::InvalidToken);
                        }
                        let previous = token.hash();
                        let token = BrowserSessionToken::generate();
                        let expires_at = if provisional {
                            issued_at + crate::browser_session::BROWSER_SESSION_TTL
                        } else {
                            expiry
                        };
                        diesel::update(browser::table.find(id.db()))
                            .set((
                                browser::token_hash.eq(token.hash()),
                                browser::previous_token_hash.eq(previous),
                                browser::token_replaced_at.eq(Utc::now()),
                                browser::expires_at.eq(expires_at),
                                browser::provisional.eq(false),
                            ))
                            .execute(conn)
                            .await?;
                        browser_cookie = Some(IssuedBrowserSession {
                            id,
                            token,
                            expires_at,
                        });
                        Some(id)
                    }
                    ("add_account", None, None) if multi_account => {
                        let bound = flow.bound_legacy_id.ok_or(AuthError::InvalidToken)?;
                        let token = legacy.ok_or(AuthError::InvalidToken)?;
                        // Cross-adoptions can name the same two identities in reverse.
                        // Lock both in UUID order before rechecking the bound session.
                        let target = verified.identity_id().map(|id| *id.as_uuid());
                        crate::db::lock!(for_update, identity::table
                            .filter(
                                identity::id
                                    .eq_any(session::table.find(bound.db()).select(session::identity_id))
                                    .or(identity::id.nullable().eq(target.db())),
                            )
                            .order(identity::id.asc())
                            .select(identity::id)
                            )
                            .load::<Uuid>(conn)
                            .await?;
                        let owner = crate::db::lock!(for_update, session::table
                            .inner_join(identity::table)
                            .filter(session::id.eq(bound.db()))
                            .filter(session::token_hash.eq(token.hash()))
                            .filter(session::revoked_at.is_null())
                            .filter(session::expires_at.gt(Utc::now()))
                            .filter(identity::state.eq("active"))
                            .select(session::identity_id)
                            )
                            .first::<Uuid>(conn)
                            .await
                            .optional()?
                            .ok_or(AuthError::InvalidToken)?;
                        let new = crate::browser_session::create_browser_session_conn(conn).await?;
                        let account = diesel::insert_into(member::table)
                            .values((
                                member::account_id.eq(uuid::Uuid::new_v4().db()),
                                member::browser_session_id.eq(new.id.db()),
                                member::identity_id.eq(owner.db()),
                                member::session_id.eq(bound.db()),
                            ))
                            .returning(member::account_id)
                            .get_result::<Uuid>(conn)
                            .await?;
                        diesel::update(browser::table.find(new.id.db()))
                            .set(browser::default_account_id.eq(account.db()))
                            .execute(conn)
                            .await?;
                        diesel::update(session::table.find(bound.db()))
                            .set(session::token_hash.eq(SessionToken::generate().hash()))
                            .execute(conn)
                            .await?;
                        let id = new.id;
                        browser_cookie = Some(new);
                        Some(id)
                    }
                    ("sign_in", None, None) if multi_account => {
                        let new = crate::browser_session::create_browser_session_conn(conn).await?;
                        let id = new.id;
                        browser_cookie = Some(new);
                        Some(id)
                    }
                    _ => return Err(AuthError::InvalidToken),
                };
                let identity = match &verified {
                    VerifiedLogin::Register(req) => {
                        let directory_id = flow.directory_id.ok_or(AuthError::SignupNotAllowed)?;
                        use crate::schema::directory;
                        let policy = crate::db::lock!(for_update, directory::table
                            .find(directory_id.db())
                            .select(directory::signup_policy)
                            )
                            .first::<String>(conn)
                            .await?;
                        if policy != "self_service" {
                            return Err(AuthError::SignupNotAllowed);
                        }
                        let username = Username::new(bound_username)
                            .map_err(|_| AuthError::InvalidCredentials)?;
                        if username.is_reserved() {
                            return Err(AuthError::UsernameTaken);
                        }
                        crate::identity::insert_identity(
                            conn,
                            directory_id,
                            &username,
                            &req.display_name,
                        )
                        .await?
                    }
                    _ => {
                        let id = verified
                            .identity_id()
                            .ok_or(AuthError::InvalidCredentials)?;
                        let row = crate::db::lock!(for_update, identity::table
                            .inner_join(crate::schema::address::table)
                            .filter(identity::id.eq(id.as_uuid().db()))
                            .select(IdentityRow::as_select())
                            )
                            .first(conn)
                            .await?;
                        let identity = crate::identity::row_to_identity(row)?;
                        if Some(identity.directory_id) != flow.directory_id
                            || identity.username.as_str() != bound_username
                        {
                            return Err(AuthError::InvalidCredentials);
                        }
                        if identity.state != IdentityState::Active {
                            return Err(AuthError::IdentityDisabled);
                        }
                        use crate::schema::{
                            credential_passphrase as phrase, credential_password as pw,
                        };
                        let (hash, version) = match &verified {
                            VerifiedLogin::Password(_) | VerifiedLogin::Totp(_, _) => {
                                let hash = crate::db::lock!(for_share, pw::table
                                    .find(id.as_uuid().db())
                                    .select(pw::hash)
                                    )
                                    .first::<String>(conn)
                                    .await
                                    .optional()?;
                                let version = match &verified {
                                    VerifiedLogin::Password(proof) => Some(&proof.version),
                                    _ => flow.password_version.as_ref(),
                                };
                                (hash, version)
                            }
                            VerifiedLogin::Passphrase(proof) | VerifiedLogin::Recover(proof, _) => {
                                let hash = crate::db::lock!(for_share, phrase::table
                                    .find(id.as_uuid().db())
                                    .filter(phrase::confirmed_at.is_not_null())
                                    .select(phrase::hash)
                                    )
                                    .first::<String>(conn)
                                    .await
                                    .optional()?;
                                (hash, Some(&proof.version))
                            }
                            VerifiedLogin::Register(_) => unreachable!(),
                        };
                        let hash = hash.ok_or(AuthError::InvalidCredentials)?;
                        if Some(&credential_version(&hash)) != version {
                            return Err(AuthError::InvalidCredentials);
                        }
                        if let VerifiedLogin::Passphrase(proof) | VerifiedLogin::Recover(proof, _) =
                            &verified
                        {
                            // The identity lock above keeps the password still.
                            let password = pw::table
                                .find(id.as_uuid().db())
                                .select(pw::hash)
                                .first::<String>(conn)
                                .await
                                .optional()?;
                            if password.as_deref().map(credential_version) != proof.password_version
                            {
                                return Err(AuthError::InvalidCredentials);
                            }
                        }
                        if let VerifiedLogin::Totp(_, code) = &verified {
                            self.verify_totp_conn(conn, id, code).await?;
                        }
                        if matches!(verified, VerifiedLogin::Password(_))
                            && crate::db::lock!(for_share, credential_totp::table
                                .find(id.as_uuid().db())
                                .select(credential_totp::confirmed_at)
                                )
                                .first::<Option<chrono::DateTime<Utc>>>(conn)
                                .await
                                .optional()?
                                .flatten()
                                .is_some()
                        {
                            return Err(AuthError::InvalidCredentials);
                        }
                        identity
                    }
                };
                let mut audit_detail = audit_detail;
                match (&verified, password_hash) {
                    (VerifiedLogin::Register(_), Some(hash)) => {
                        crate::credential::insert_password(conn, identity.id, &hash).await?;
                    }
                    (_, Some(hash)) => {
                        // Before the new session is minted, which survives.
                        let ended =
                            crate::credential::replace_password(conn, identity.id, &hash).await?;
                        if let Some(detail) = audit_detail
                            .get_or_insert_with(|| serde_json::json!({}))
                            .as_object_mut()
                        {
                            detail.insert("ended".into(), serde_json::json!(ended));
                        }
                    }
                    (_, None) => {}
                }
                let identity_id = *identity.id.as_uuid();
                let issued =
                    crate::session::mint_session_conn(conn, identity, AuthMethod::Password, ttl)
                        .await?;
                let mut account_id = None;
                if let Some(browser_id) = browser_id {
                    let existing = crate::db::lock!(for_update, member::table
                        .filter(member::browser_session_id.eq(browser_id.db()))
                        .filter(member::identity_id.eq(identity_id.db()))
                        .select((member::account_id, member::session_id))
                        )
                        .first::<(Uuid, Uuid)>(conn)
                        .await
                        .optional()?;
                    let session_id = *issued.session.id.as_uuid();
                    account_id = Some(if let Some((account, old_session)) = existing {
                        diesel::update(member::table.find((browser_id.db(), account.db())))
                            .set(member::session_id.eq(session_id.db()))
                            .execute(conn)
                            .await?;
                        diesel::update(session::table.find(old_session.db()))
                            .set(session::revoked_at.eq(Utc::now()))
                            .execute(conn)
                            .await?;
                        account
                    } else {
                        diesel::insert_into(member::table)
                            .values((
                                member::account_id.eq(uuid::Uuid::new_v4().db()),
                                member::browser_session_id.eq(browser_id.db()),
                                member::identity_id.eq(identity_id.db()),
                                member::session_id.eq(session_id.db()),
                            ))
                            .returning(member::account_id)
                            .get_result(conn)
                            .await?
                    });
                    crate::browser_mutation::default_to_only_account(conn, browser_id).await?;
                }
                use crate::schema::oauth_authorization_request as chooser;
                if let Some(browser_id) = browser_id {
                    diesel::update(chooser::table.filter(chooser::login_id.eq(id)))
                        .set((
                            chooser::session_id.eq(issued.session.id.as_uuid().db()),
                            chooser::browser_id.eq(browser_id.db()),
                            chooser::legacy_id.eq(None::<Uuid>),
                        ))
                        .execute(conn)
                        .await?;
                }
                diesel::update(login_flow::table.find(id))
                    .set(login_flow::state.eq("completed"))
                    .execute(conn)
                    .await?;
                let factor_status =
                    crate::factor::factor_status_conn(conn, issued.session.identity.id).await?;
                let actor = crate::direct_login::login_actor(
                    conn,
                    flow.direct_caller.as_deref(),
                    issued.session.identity.id,
                )
                .await?;
                crate::audit::audit_conn(
                    conn,
                    actor,
                    audit_action,
                    serde_json::json!({
                        "session_id": issued.session.id.to_string(),
                        "identity_id": identity_id.to_string(),
                    }),
                    audit_detail,
                )
                .await?;
                Ok(CompletedLogin {
                    factor_status,
                    adopted_legacy: flow.bound_legacy_id.is_some(),
                    issued,
                    account_id,
                    browser_cookie,
                })
            }
            .scope_boxed()
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[cfg_attr(feature = "postgres", ignore = "requires a PostgreSQL DATABASE_URL that can create databases")]
    async fn changed_credentials_invalidate_pending_login_proofs() {
        let db = crate::test_db::TestDb::new();
        let engine = Engine::new(EngineConfig {
            database_url: db.url().into(),
            pepper: PepperConfig {
                current_version: 1,
                peppers: [(1, "test-pepper".to_owned().into())].into(),
            },
            session_ttl: std::time::Duration::from_secs(3600),
        })
        .await
        .unwrap();
        engine.run_migrations().await.unwrap();
        let username = Username::new(&Uuid::now_v7().simple().to_string()).unwrap();
        let identity = engine.create_identity(engine.list_directories().await.unwrap()[0].id, &username, "test").await.unwrap();
        let password = Password::new("original test password".to_owned().into()).unwrap();
        engine.set_password(identity.id, &password).await.unwrap();
        let single = engine.create_login_flow(None).await.unwrap();
        let multi = engine.create_login_flow(None).await.unwrap();
        for flow in [&single, &multi] {
            engine
                .identify_login_flow(
                    &flow.id,
                    &flow.csrf_token,
                    username.as_str(),
                    Some(identity.directory_id),
                )
                .await
                .unwrap();
        }
        let (_, first) = engine
            .verify_login_password_in_directory(Some(identity.directory_id), &username, &password)
            .await
            .unwrap();
        let (_, second) = engine
            .verify_login_password_in_directory(Some(identity.directory_id), &username, &password)
            .await
            .unwrap();
        engine
            .set_password(
                identity.id,
                &Password::new("replacement test password".to_owned().into()).unwrap(),
            )
            .await
            .unwrap();

        async fn assert_stale(
            engine: &Engine,
            flow: crate::flow::FlowInfo,
            attempt: VerifiedLogin,
        ) {
            assert!(matches!(
                engine
                    .finish_login_flow(
                        &flow.id,
                        &flow.csrf_token,
                        None,
                        None,
                        false,
                        attempt,
                        "authenticate",
                        None
                    )
                    .await,
                Err(AuthError::InvalidCredentials)
            ));
        }
        assert_stale(&engine, single, VerifiedLogin::Password(first)).await;

        let phrase = engine
            .begin_passphrase_enrollment(identity.id)
            .await
            .unwrap();
        engine
            .confirm_passphrase(identity.id, &phrase, None)
            .await
            .unwrap();
        let enrolled = engine.begin_totp_enrollment(identity.id).await.unwrap();
        let secret = totp_rs::Secret::Encoded(enrolled.secret_base32)
            .to_bytes()
            .unwrap();
        let totp = totp_rs::TOTP::new_unchecked(
            totp_rs::Algorithm::SHA1,
            6,
            1,
            30,
            secret,
            None,
            "test".into(),
        );
        let now = Utc::now().timestamp() as u64;
        engine
            .confirm_totp(identity.id, &totp.generate(now))
            .await
            .unwrap();
        // Even a late transition with an old password proof must fail at completion.
        engine
            .set_flow_awaiting_totp(&multi.id, second)
            .await
            .unwrap();
        let code = totp.generate(now + 30);
        assert_stale(
            &engine,
            multi,
            VerifiedLogin::Totp(identity.id, code.clone()),
        )
        .await;
        engine.verify_totp(identity.id, &code).await.unwrap();

        let (_, login) = engine
            .verify_login_passphrase_in_directory(Some(identity.directory_id), &username, &phrase)
            .await
            .unwrap();
        let (_, recovery) = engine
            .verify_login_passphrase_in_directory(Some(identity.directory_id), &username, &phrase)
            .await
            .unwrap();
        engine.remove_passphrase(identity.id).await.unwrap();
        for attempt in [
            VerifiedLogin::Passphrase(login),
            VerifiedLogin::Recover(recovery, password),
        ] {
            let flow = engine.create_login_flow(None).await.unwrap();
            engine
                .identify_login_flow(
                    &flow.id,
                    &flow.csrf_token,
                    username.as_str(),
                    Some(identity.directory_id),
                )
                .await
                .unwrap();
            assert_stale(&engine, flow, attempt).await;
        }
    }
}
