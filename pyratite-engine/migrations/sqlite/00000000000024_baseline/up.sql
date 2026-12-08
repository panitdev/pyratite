-- SQLite baseline: the PostgreSQL schema as of migration 24
-- (00000000000024_flow_identifier), in one step. There is no older SQLite
-- schema to upgrade. From here on, every schema change needs a migration in
-- both migrations/postgres and migrations/sqlite.
--
-- Type mapping (see crate::db::sql_types):
--   uuid         -> BLOB, 16 bytes
--   timestamptz  -> TEXT, 'YYYY-MM-DD HH:MM:SS[.f]+00:00' (UTC; text order
--                   is time order)
--   text[], uuid[] -> TEXT, a JSON array (UUIDs hyphenated)
--   jsonb        -> TEXT, JSON
--   citext       -> TEXT COLLATE NOCASE (the engine ASCII-lowercases these)
--   bytea        -> BLOB
--   bigserial    -> INTEGER PRIMARY KEY AUTOINCREMENT
--   name_policy  -> TEXT with a CHECK
--
-- The engine supplies ids and timestamps; the defaults below exist for
-- parity with PostgreSQL and for hand-written fixtures.

CREATE TABLE directory (
    id BLOB NOT NULL PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('open', 'managed')),
    primary_domain TEXT COLLATE NOCASE,
    signup_policy TEXT NOT NULL DEFAULT 'admin_only'
        CHECK (signup_policy IN ('self_service', 'invite_only', 'admin_only')),
    name_policy TEXT NOT NULL DEFAULT 'slug' CHECK (name_policy IN ('slug', 'dotted')),
    -- primary_domain may only name a domain of this directory.
    CONSTRAINT directory_primary_domain_fkey
        FOREIGN KEY (primary_domain, id) REFERENCES domain (name, directory_id)
);

CREATE TABLE domain (
    name TEXT COLLATE NOCASE NOT NULL PRIMARY KEY,
    directory_id BLOB NOT NULL UNIQUE REFERENCES directory (id),
    verified_at TEXT,
    challenge TEXT,
    UNIQUE (name, directory_id)
);

CREATE TABLE identity (
    id BLOB NOT NULL PRIMARY KEY,
    display_name TEXT NOT NULL,
    avatar_url TEXT,
    state TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    directory_id BLOB NOT NULL REFERENCES directory (id),
    CONSTRAINT identity_id_directory_unique UNIQUE (id, directory_id)
);
CREATE INDEX idx_identity_directory ON identity (directory_id);

CREATE TABLE address (
    id BLOB NOT NULL PRIMARY KEY DEFAULT (randomblob(16)),
    directory_id BLOB NOT NULL REFERENCES directory (id),
    local_part TEXT COLLATE NOCASE NOT NULL,
    identity_id BLOB UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('active', 'reserved', 'retired')),
    CONSTRAINT address_check CHECK (identity_id IS NULL OR state = 'active'),
    CONSTRAINT address_identity_id_directory_id_fkey
        FOREIGN KEY (identity_id, directory_id) REFERENCES identity (id, directory_id)
);
CREATE UNIQUE INDEX address_current_local_part_unique
    ON address (directory_id, local_part) WHERE state <> 'retired';

CREATE TABLE directory_role (
    identity_id BLOB NOT NULL,
    directory_id BLOB NOT NULL REFERENCES directory (id),
    role TEXT NOT NULL,
    PRIMARY KEY (identity_id, directory_id, role),
    FOREIGN KEY (identity_id, directory_id) REFERENCES identity (id, directory_id)
        ON DELETE CASCADE
);
CREATE INDEX idx_directory_role_directory ON directory_role (directory_id);

CREATE TABLE credential_password (
    identity_id BLOB NOT NULL PRIMARY KEY REFERENCES identity (id) ON DELETE CASCADE,
    hash TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE credential_totp (
    identity_id BLOB NOT NULL PRIMARY KEY REFERENCES identity (id) ON DELETE CASCADE,
    secret_encrypted TEXT NOT NULL,
    confirmed_at TEXT,
    last_used_step INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE credential_passphrase (
    identity_id BLOB NOT NULL PRIMARY KEY REFERENCES identity (id) ON DELETE CASCADE,
    hash TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    confirmed_at TEXT
);

CREATE TABLE session (
    id BLOB NOT NULL PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    identity_id BLOB NOT NULL REFERENCES identity (id) ON DELETE CASCADE,
    authenticated_via TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    CONSTRAINT session_id_identity_unique UNIQUE (id, identity_id)
);
CREATE INDEX idx_session_expires ON session (expires_at) WHERE revoked_at IS NULL;
CREATE INDEX idx_session_identity ON session (identity_id);

CREATE TABLE browser_session (
    id BLOB NOT NULL PRIMARY KEY DEFAULT (randomblob(16)),
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    issued_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f+00:00', 'now')),
    expires_at TEXT NOT NULL
        DEFAULT (strftime('%Y-%m-%d %H:%M:%f+00:00', 'now', '+30 days')),
    revoked_at TEXT,
    default_account_id BLOB,
    provisional BOOLEAN NOT NULL DEFAULT FALSE,
    -- At most 720 hours. julianday() is a float, so the bound allows
    -- 1e-7 days (about 9 ms) for rounding.
    CONSTRAINT browser_session_check CHECK (
        expires_at > issued_at
        AND julianday(expires_at) - julianday(issued_at) <= 30.0000001
    ),
    CONSTRAINT browser_session_default_fk
        FOREIGN KEY (id, default_account_id)
        REFERENCES browser_session_account (browser_session_id, account_id)
);
CREATE INDEX idx_browser_session_expires ON browser_session (expires_at);

CREATE TABLE browser_session_account (
    browser_session_id BLOB NOT NULL REFERENCES browser_session (id) ON DELETE CASCADE,
    account_id BLOB NOT NULL DEFAULT (randomblob(16)),
    identity_id BLOB NOT NULL,
    session_id BLOB NOT NULL UNIQUE,
    PRIMARY KEY (browser_session_id, account_id),
    UNIQUE (browser_session_id, identity_id),
    FOREIGN KEY (session_id, identity_id) REFERENCES session (id, identity_id)
        ON DELETE CASCADE
);

-- Removing the default account of a browser clears the default first.
CREATE TRIGGER clear_removed_browser_default
BEFORE DELETE ON browser_session_account
FOR EACH ROW
BEGIN
    UPDATE browser_session SET default_account_id = NULL
    WHERE id = OLD.browser_session_id AND default_account_id = OLD.account_id;
END;

CREATE TABLE login_flow (
    id TEXT NOT NULL PRIMARY KEY,
    return_to TEXT,
    csrf_token TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'created',
    attempts INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    identity_id BLOB REFERENCES identity (id) ON DELETE CASCADE,
    login_intent TEXT NOT NULL DEFAULT 'legacy',
    bound_browser_id BLOB REFERENCES browser_session (id) ON DELETE CASCADE,
    bound_legacy_id BLOB REFERENCES session (id) ON DELETE CASCADE,
    password_version BLOB,
    directory_id BLOB REFERENCES directory (id),
    username TEXT,
    CONSTRAINT flow_identifier_pair CHECK (directory_id IS NULL OR username IS NOT NULL),
    CONSTRAINT login_flow_browser_intent CHECK (
        (login_intent = 'legacy' AND bound_browser_id IS NULL AND bound_legacy_id IS NULL)
        OR (login_intent = 'sign_in' AND bound_legacy_id IS NULL)
        OR (login_intent = 'add_account'
            AND (bound_browser_id IS NOT NULL) + (bound_legacy_id IS NOT NULL) = 1)
    )
);

CREATE TABLE invite_code (
    code_hash BLOB NOT NULL PRIMARY KEY,
    created_at TEXT NOT NULL,
    used_by BLOB REFERENCES identity (id),
    used_at TEXT
);

CREATE TABLE service (
    id BLOB NOT NULL PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash BLOB NOT NULL UNIQUE,
    grants TEXT NOT NULL DEFAULT '[]',
    return_origins TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    subject TEXT NOT NULL,
    detail TEXT
);
CREATE INDEX idx_audit_log_action ON audit_log (action);
CREATE INDEX idx_audit_log_at ON audit_log (at);

CREATE TABLE identity_link (
    provider TEXT NOT NULL,
    subject TEXT NOT NULL,
    identity_id BLOB NOT NULL REFERENCES identity (id) ON DELETE CASCADE,
    verified_at TEXT,
    linked_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f+00:00', 'now')),
    PRIMARY KEY (provider, subject)
);
CREATE INDEX idx_identity_link_identity_id ON identity_link (identity_id);

CREATE TABLE rate_limit_window (
    key TEXT NOT NULL,
    window_start TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (key, window_start)
);

CREATE TABLE oauth_client (
    client_id TEXT NOT NULL PRIMARY KEY,
    client_secret_hash BLOB,
    client_name TEXT NOT NULL,
    client_uri TEXT,
    logo_uri TEXT,
    redirect_uris TEXT NOT NULL,
    grant_types TEXT NOT NULL DEFAULT '["authorization_code","refresh_token"]',
    scopes TEXT NOT NULL DEFAULT '[]',
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
    registration_source TEXT NOT NULL DEFAULT 'admin',
    first_party BOOLEAN NOT NULL DEFAULT FALSE,
    trust_state TEXT NOT NULL DEFAULT 'untrusted',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f+00:00', 'now')),
    last_used_at TEXT,
    revoked_at TEXT,
    audience_restricted BOOLEAN NOT NULL DEFAULT FALSE,
    registrar_service_id BLOB,
    scope_ceiling_explicit BOOLEAN NOT NULL,
    CONSTRAINT oauth_client_ceiling_provenance
        CHECK (scope_ceiling_explicit OR registration_source IN ('dynamic', 'cimd')),
    -- PostgreSQL: client_id LIKE 'https://%' (case-sensitive); SQLite's LIKE
    -- is not, so compare the prefix.
    CONSTRAINT oauth_client_cimd_id_is_url
        CHECK ((registration_source = 'cimd') = (substr(client_id, 1, 8) = 'https://')),
    CONSTRAINT oauth_client_cimd_is_never_first_party
        CHECK (NOT (registration_source = 'cimd' AND first_party)),
    CONSTRAINT oauth_client_cimd_is_public
        CHECK (registration_source <> 'cimd'
               OR (client_secret_hash IS NULL AND token_endpoint_auth_method = 'none')),
    CONSTRAINT oauth_client_dynamic_is_never_first_party
        CHECK (NOT (registration_source = 'dynamic' AND first_party)),
    CONSTRAINT oauth_client_registrar_has_registrar
        CHECK ((registration_source = 'registrar') = (registrar_service_id IS NOT NULL)),
    CONSTRAINT oauth_client_registrar_is_never_first_party
        CHECK (NOT (registration_source = 'registrar' AND first_party)),
    CONSTRAINT oauth_client_registration_source
        CHECK (registration_source IN ('admin', 'dynamic', 'registrar', 'cimd')),
    CONSTRAINT oauth_client_trust_state CHECK (trust_state IN ('untrusted', 'trusted'))
);

CREATE TABLE oauth_resource (
    resource_uri TEXT NOT NULL,
    service_id BLOB REFERENCES service (id) ON DELETE CASCADE,
    scopes TEXT NOT NULL DEFAULT '[]',
    scope_descriptions TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f+00:00', 'now')),
    id BLOB NOT NULL PRIMARY KEY DEFAULT (randomblob(16)),
    registration_source TEXT NOT NULL,
    registrar_service_id BLOB,
    allowed_cimd_client_ids TEXT NOT NULL DEFAULT '[]',
    dcr_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    cimd_open BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_client_registrars TEXT NOT NULL DEFAULT '[]',
    CONSTRAINT oauth_resource_registration UNIQUE (id, resource_uri),
    CONSTRAINT oauth_resource_uri_unique UNIQUE (resource_uri),
    CONSTRAINT oauth_resource_delegated_registrar
        CHECK (registration_source <> 'delegated' OR registrar_service_id IS NOT NULL),
    CONSTRAINT oauth_resource_registration_source
        CHECK (registration_source IN ('service', 'delegated', 'userinfo')),
    CONSTRAINT oauth_resource_service_owner
        CHECK ((registration_source = 'service') = (service_id IS NOT NULL)),
    CONSTRAINT oauth_resource_userinfo_audience
        CHECK ((registration_source = 'userinfo') = (resource_uri = 'urn:pyratite:oauth:userinfo'))
);
CREATE INDEX idx_oauth_resource_service ON oauth_resource (service_id);

-- A registration's identity, URI, source and registrar never change.
CREATE TRIGGER oauth_resource_identity_is_immutable
BEFORE UPDATE ON oauth_resource
FOR EACH ROW
WHEN NEW.id IS NOT OLD.id
    OR NEW.resource_uri IS NOT OLD.resource_uri
    OR NEW.registration_source IS NOT OLD.registration_source
    OR NEW.registrar_service_id IS NOT OLD.registrar_service_id
BEGIN
    SELECT RAISE(ABORT, 'oauth_resource identity, URI, source and registrar are immutable');
END;

CREATE TABLE oauth_client_audience (
    client_id TEXT NOT NULL REFERENCES oauth_client (client_id) ON DELETE CASCADE,
    registration_id BLOB NOT NULL REFERENCES oauth_resource (id) ON DELETE CASCADE,
    PRIMARY KEY (client_id, registration_id)
);
CREATE INDEX idx_oauth_client_audience_registration ON oauth_client_audience (registration_id);

CREATE TABLE oauth_consent (
    client_id TEXT NOT NULL REFERENCES oauth_client (client_id) ON DELETE CASCADE,
    identity_id BLOB NOT NULL REFERENCES identity (id) ON DELETE CASCADE,
    resource_uri TEXT NOT NULL,
    scopes TEXT NOT NULL,
    granted_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f+00:00', 'now')),
    revoked_at TEXT,
    registration_id BLOB NOT NULL,
    PRIMARY KEY (client_id, identity_id, registration_id),
    CONSTRAINT oauth_consent_registration FOREIGN KEY (registration_id, resource_uri)
        REFERENCES oauth_resource (id, resource_uri) ON DELETE CASCADE
);
CREATE INDEX idx_oauth_consent_identity ON oauth_consent (identity_id);
CREATE INDEX idx_oauth_consent_registration ON oauth_consent (registration_id);

CREATE TABLE oauth_consent_flow (
    id TEXT NOT NULL PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_client (client_id) ON DELETE CASCADE,
    identity_id BLOB NOT NULL REFERENCES identity (id) ON DELETE CASCADE,
    session_id BLOB NOT NULL,
    resource_uri TEXT NOT NULL,
    scopes TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    state TEXT,
    nonce TEXT,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    decided_at TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f+00:00', 'now')),
    account_id BLOB,
    registration_id BLOB NOT NULL,
    CONSTRAINT oauth_consent_flow_registration FOREIGN KEY (registration_id, resource_uri)
        REFERENCES oauth_resource (id, resource_uri) ON DELETE CASCADE
);
CREATE INDEX idx_oauth_consent_flow_registration ON oauth_consent_flow (registration_id);

CREATE TABLE oauth_authorization_code (
    code_hash BLOB NOT NULL PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_client (client_id) ON DELETE CASCADE,
    identity_id BLOB NOT NULL REFERENCES identity (id) ON DELETE CASCADE,
    session_id BLOB NOT NULL,
    resource_uri TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scopes TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL,
    nonce TEXT,
    issued_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f+00:00', 'now')),
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    registration_id BLOB NOT NULL,
    CONSTRAINT oauth_authorization_code_registration FOREIGN KEY (registration_id, resource_uri)
        REFERENCES oauth_resource (id, resource_uri) ON DELETE CASCADE
);
CREATE INDEX idx_oauth_code_expires ON oauth_authorization_code (expires_at);
CREATE INDEX idx_oauth_code_registration ON oauth_authorization_code (registration_id);

CREATE TABLE oauth_refresh_token (
    token_hash BLOB NOT NULL PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_client (client_id) ON DELETE CASCADE,
    identity_id BLOB NOT NULL REFERENCES identity (id) ON DELETE CASCADE,
    session_id BLOB NOT NULL,
    resource_uri TEXT NOT NULL,
    scopes TEXT NOT NULL,
    family_id BLOB NOT NULL,
    parent_hash BLOB,
    issued_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f+00:00', 'now')),
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    revoked_at TEXT,
    registration_id BLOB NOT NULL,
    CONSTRAINT oauth_refresh_token_registration FOREIGN KEY (registration_id, resource_uri)
        REFERENCES oauth_resource (id, resource_uri) ON DELETE CASCADE
);
CREATE INDEX idx_oauth_refresh_client_identity ON oauth_refresh_token (client_id, identity_id);
CREATE INDEX idx_oauth_refresh_family ON oauth_refresh_token (family_id);
CREATE INDEX idx_oauth_refresh_identity ON oauth_refresh_token (identity_id);
CREATE INDEX idx_oauth_refresh_registration ON oauth_refresh_token (registration_id);

CREATE TABLE oauth_signing_key (
    kid TEXT NOT NULL PRIMARY KEY,
    algorithm TEXT NOT NULL,
    private_key_encrypted TEXT NOT NULL,
    public_jwk TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f+00:00', 'now')),
    activated_at TEXT,
    retired_at TEXT
);
-- At most one active key (PostgreSQL indexes the constant `true`).
CREATE UNIQUE INDEX idx_oauth_signing_key_active ON oauth_signing_key ((1))
    WHERE activated_at IS NOT NULL AND retired_at IS NULL;

CREATE TABLE oauth_authorization_request (
    id TEXT NOT NULL PRIMARY KEY,
    browser_id BLOB REFERENCES browser_session (id) ON DELETE CASCADE,
    legacy_id BLOB REFERENCES session (id) ON DELETE CASCADE,
    request TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    login_id TEXT UNIQUE REFERENCES login_flow (id) ON DELETE CASCADE,
    session_id BLOB,
    registration_id BLOB NOT NULL REFERENCES oauth_resource (id) ON DELETE CASCADE,
    CONSTRAINT oauth_authorization_request_check
        CHECK ((browser_id IS NOT NULL) + (legacy_id IS NOT NULL) = 1)
);
CREATE INDEX idx_oauth_authorization_request_registration
    ON oauth_authorization_request (registration_id);
CREATE INDEX oauth_authorization_request_expiry ON oauth_authorization_request (expires_at);

CREATE TABLE oauth_resource_reservation (
    resource_uri TEXT NOT NULL PRIMARY KEY,
    registration_id BLOB NOT NULL UNIQUE,
    registration_source TEXT NOT NULL,
    service_id BLOB,
    registrar_service_id BLOB,
    deleted_at TEXT NOT NULL,
    reserved_until TEXT NOT NULL
);
CREATE INDEX idx_oauth_resource_reservation_until
    ON oauth_resource_reservation (reserved_until);

CREATE TABLE oauth_access_ttl_high_water (
    singleton BOOLEAN NOT NULL DEFAULT TRUE PRIMARY KEY CHECK (singleton),
    max_access_ttl_secs INTEGER NOT NULL CHECK (max_access_ttl_secs > 0)
);

-- Seed rows (PostgreSQL migrations 19 and 22), with explicit ids and times.
INSERT INTO directory (id, kind, signup_policy, name_policy)
VALUES (X'00000000000000000000000000000001', 'open', 'self_service', 'slug');

-- The reserved names of the default directory (PostgreSQL migration 22).
INSERT INTO address (directory_id, local_part, state)
SELECT X'00000000000000000000000000000001', value, 'reserved'
FROM json_each('[
    "abuse", "admin", "administrator", "autoconfig", "autodiscover", "ftp",
    "hostmaster", "info", "mailer-daemon", "marketing", "no-reply", "noc",
    "noreply", "postmaster", "pyratite", "root", "sales", "security", "spam",
    "support", "sysadmin", "usenet", "uucp", "webmaster", "www"
]');

INSERT INTO oauth_resource
    (id, resource_uri, registration_source, scope_descriptions, created_at)
VALUES (
    X'feb757bb587745ba8bd47538ba749441',
    'urn:pyratite:oauth:userinfo',
    'userinfo',
    '{"openid": "Sign in with your Pyratite account"}',
    '2026-12-08 00:00:00+00:00'
);
