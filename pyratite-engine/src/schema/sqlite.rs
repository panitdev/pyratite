// The SQLite schema: the same tables as `postgres.rs`, without the `pyratite.`
// schema qualifier (SQLite has none). Column types resolve through
// `crate::db::sql_types`, which maps them onto SQLite storage. Keep the two
// files in step: every column added to one belongs in the other.
// The one exception is `rate_limit_window`: SQLite builds count in memory.

pub mod sql_types {
    /// Stored as `TEXT` with a `CHECK` constraint instead of a native enum.
    #[derive(diesel::sql_types::SqlType, diesel::query_builder::QueryId)]
    #[diesel(sqlite_type(name = "Text"))]
    pub struct NamePolicy;
}

diesel::table! {
    use crate::db::sql_types::*;
    use super::sql_types::NamePolicy;
    directory (id) {
        id -> Uuid,
        kind -> Text,
        primary_domain -> Nullable<Text>,
        signup_policy -> Text,
        name_policy -> NamePolicy,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    domain (name) {
        name -> Text,
        directory_id -> Uuid,
        verified_at -> Nullable<TimestamptzSqlite>,
        challenge -> Nullable<Text>,
    }
}

diesel::joinable!(domain -> directory (directory_id));

diesel::table! {
    use crate::db::sql_types::*;

    address (id) {
        id -> Uuid,
        directory_id -> Uuid,
        local_part -> Text,
        identity_id -> Nullable<Uuid>,
        state -> Text,
    }
}

diesel::joinable!(address -> identity (identity_id));
diesel::joinable!(identity -> directory (directory_id));

diesel::table! {
    use crate::db::sql_types::*;

    identity (id) {
        id -> Uuid,
        directory_id -> Uuid,
        display_name -> Text,
        avatar_url -> Nullable<Text>,
        state -> Text,
        created_at -> TimestamptzSqlite,
        updated_at -> TimestamptzSqlite,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    credential_password (identity_id) {
        identity_id -> Uuid,
        hash -> Text,
        updated_at -> TimestamptzSqlite,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    credential_totp (identity_id) {
        identity_id -> Uuid,
        secret_encrypted -> Text,
        confirmed_at -> Nullable<TimestamptzSqlite>,
        last_used_step -> Nullable<Int8>,
        created_at -> TimestamptzSqlite,
        updated_at -> TimestamptzSqlite,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    credential_passphrase (identity_id) {
        identity_id -> Uuid,
        hash -> Text,
        updated_at -> TimestamptzSqlite,
        confirmed_at -> Nullable<TimestamptzSqlite>,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    session (id) {
        id -> Uuid,
        token_hash -> Bytea,
        identity_id -> Uuid,
        authenticated_via -> Jsonb,
        issued_at -> TimestamptzSqlite,
        expires_at -> TimestamptzSqlite,
        revoked_at -> Nullable<TimestamptzSqlite>,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    login_flow (id) {
        id -> Text,
        return_to -> Nullable<Text>,
        csrf_token -> Text,
        state -> Text,
        attempts -> Int4,
        error -> Nullable<Text>,
        expires_at -> TimestamptzSqlite,
        created_at -> TimestamptzSqlite,
        identity_id -> Nullable<Uuid>,
        login_intent -> Text,
        bound_browser_id -> Nullable<Uuid>,
        bound_legacy_id -> Nullable<Uuid>,
        password_version -> Nullable<Bytea>,
        directory_id -> Nullable<Uuid>,
        username -> Nullable<Text>,
        direct_caller -> Nullable<Text>,
        flow_token_hash -> Nullable<Bytea>,
        flow_token_required -> Bool,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    invite_code (code_hash) {
        code_hash -> Bytea,
        created_at -> TimestamptzSqlite,
        used_by -> Nullable<Uuid>,
        used_at -> Nullable<TimestamptzSqlite>,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    service (id) {
        id -> Uuid,
        name -> Text,
        token_hash -> Bytea,
        grants -> Array<Text>,
        return_origins -> Array<Text>,
        created_at -> TimestamptzSqlite,
        revoked_at -> Nullable<TimestamptzSqlite>,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    audit_log (id) {
        id -> Int8,
        at -> TimestamptzSqlite,
        actor -> Jsonb,
        action -> Text,
        subject -> Jsonb,
        detail -> Nullable<Jsonb>,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    identity_link (provider, subject) {
        provider -> Text,
        subject -> Text,
        identity_id -> Uuid,
        verified_at -> Nullable<TimestamptzSqlite>,
        linked_at -> TimestamptzSqlite,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    oauth_client (client_id) {
        client_id -> Text,
        client_secret_hash -> Nullable<Bytea>,
        client_name -> Text,
        client_uri -> Nullable<Text>,
        logo_uri -> Nullable<Text>,
        redirect_uris -> Array<Text>,
        grant_types -> Array<Text>,
        scopes -> Array<Text>,
        token_endpoint_auth_method -> Text,
        registration_source -> Text,
        first_party -> Bool,
        trust_state -> Text,
        created_at -> TimestamptzSqlite,
        last_used_at -> Nullable<TimestamptzSqlite>,
        revoked_at -> Nullable<TimestamptzSqlite>,
        audience_restricted -> Bool,
        registrar_service_id -> Nullable<Uuid>,
        scope_ceiling_explicit -> Bool,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    oauth_resource (id) {
        resource_uri -> Text,
        service_id -> Nullable<Uuid>,
        scopes -> Array<Text>,
        scope_descriptions -> Jsonb,
        created_at -> TimestamptzSqlite,
        id -> Uuid,
        registration_source -> Text,
        registrar_service_id -> Nullable<Uuid>,
        allowed_cimd_client_ids -> Array<Text>,
        cimd_open -> Bool,
        dcr_enabled -> Bool,
        allowed_client_registrars -> Array<Uuid>,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    oauth_client_audience (client_id, registration_id) {
        client_id -> Text,
        registration_id -> Uuid,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    oauth_consent (client_id, identity_id, registration_id) {
        client_id -> Text,
        identity_id -> Uuid,
        resource_uri -> Text,
        scopes -> Array<Text>,
        granted_at -> TimestamptzSqlite,
        revoked_at -> Nullable<TimestamptzSqlite>,
        registration_id -> Uuid,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    oauth_consent_flow (id) {
        id -> Text,
        client_id -> Text,
        identity_id -> Uuid,
        session_id -> Uuid,
        account_id -> Nullable<Uuid>,
        resource_uri -> Text,
        scopes -> Array<Text>,
        redirect_uri -> Text,
        state -> Nullable<Text>,
        nonce -> Nullable<Text>,
        code_challenge -> Text,
        code_challenge_method -> Text,
        csrf_token -> Text,
        decided_at -> Nullable<TimestamptzSqlite>,
        expires_at -> TimestamptzSqlite,
        created_at -> TimestamptzSqlite,
        registration_id -> Uuid,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    oauth_authorization_code (code_hash) {
        code_hash -> Bytea,
        client_id -> Text,
        identity_id -> Uuid,
        session_id -> Uuid,
        resource_uri -> Text,
        redirect_uri -> Text,
        scopes -> Array<Text>,
        code_challenge -> Text,
        code_challenge_method -> Text,
        nonce -> Nullable<Text>,
        issued_at -> TimestamptzSqlite,
        expires_at -> TimestamptzSqlite,
        consumed_at -> Nullable<TimestamptzSqlite>,
        registration_id -> Uuid,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    oauth_refresh_token (token_hash) {
        token_hash -> Bytea,
        client_id -> Text,
        identity_id -> Uuid,
        session_id -> Uuid,
        resource_uri -> Text,
        scopes -> Array<Text>,
        family_id -> Uuid,
        parent_hash -> Nullable<Bytea>,
        issued_at -> TimestamptzSqlite,
        expires_at -> TimestamptzSqlite,
        consumed_at -> Nullable<TimestamptzSqlite>,
        revoked_at -> Nullable<TimestamptzSqlite>,
        registration_id -> Uuid,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    oauth_signing_key (kid) {
        kid -> Text,
        algorithm -> Text,
        private_key_encrypted -> Text,
        public_jwk -> Jsonb,
        created_at -> TimestamptzSqlite,
        activated_at -> Nullable<TimestamptzSqlite>,
        retired_at -> Nullable<TimestamptzSqlite>,
    }
}

diesel::joinable!(credential_password -> identity (identity_id));
diesel::joinable!(credential_totp -> identity (identity_id));
diesel::joinable!(credential_passphrase -> identity (identity_id));
diesel::joinable!(identity_link -> identity (identity_id));
diesel::table! {
    use crate::db::sql_types::*;

    browser_session (id) {
        id -> Uuid,
        token_hash -> Bytea,
        issued_at -> TimestamptzSqlite,
        expires_at -> TimestamptzSqlite,
        revoked_at -> Nullable<TimestamptzSqlite>,
        default_account_id -> Nullable<Uuid>,
        provisional -> Bool,
        previous_token_hash -> Nullable<Bytea>,
        token_replaced_at -> Nullable<TimestamptzSqlite>,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    browser_session_account (browser_session_id, account_id) {
        browser_session_id -> Uuid,
        account_id -> Uuid,
        identity_id -> Uuid,
        session_id -> Uuid,
    }
}

diesel::joinable!(browser_session_account -> browser_session (browser_session_id));
diesel::joinable!(browser_session_account -> session (session_id));
diesel::joinable!(session -> identity (identity_id));
diesel::joinable!(oauth_resource -> service (service_id));
diesel::joinable!(oauth_consent -> identity (identity_id));
diesel::joinable!(oauth_consent -> oauth_client (client_id));
diesel::joinable!(oauth_consent -> oauth_resource (registration_id));
diesel::joinable!(oauth_client_audience -> oauth_client (client_id));
diesel::joinable!(oauth_client_audience -> oauth_resource (registration_id));

diesel::allow_tables_to_appear_in_same_query!(
    identity,
    domain,
    address,
    directory,
    credential_password,
    credential_totp,
    credential_passphrase,
    identity_link,
    session,
    browser_session,
    browser_session_account,
    service,
    oauth_client,
    oauth_resource,
    oauth_client_audience,
    oauth_consent,
    oauth_consent_flow,
    oauth_authorization_code,
    oauth_refresh_token,
);

diesel::table! {
    use crate::db::sql_types::*;

    oauth_authorization_request (id) {
        id -> Text,
        browser_id -> Nullable<Uuid>,
        legacy_id -> Nullable<Uuid>,
        request -> Jsonb,
        expires_at -> TimestamptzSqlite,
        login_id -> Nullable<Text>,
        session_id -> Nullable<Uuid>,
        registration_id -> Uuid,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    oauth_resource_reservation (resource_uri) {
        resource_uri -> Text,
        registration_id -> Uuid,
        registration_source -> Text,
        service_id -> Nullable<Uuid>,
        registrar_service_id -> Nullable<Uuid>,
        deleted_at -> TimestamptzSqlite,
        reserved_until -> TimestamptzSqlite,
    }
}

diesel::table! {
    use crate::db::sql_types::*;

    oauth_access_ttl_high_water (singleton) {
        singleton -> Bool,
        max_access_ttl_secs -> Int8,
    }
}
