ALTER TABLE pyratite.browser_session ADD COLUMN provisional boolean NOT NULL DEFAULT false;
CREATE TABLE pyratite.oauth_authorization_request (
    id text PRIMARY KEY,
    browser_id uuid REFERENCES pyratite.browser_session(id) ON DELETE CASCADE,
    legacy_id uuid REFERENCES pyratite.session(id) ON DELETE CASCADE,
    CHECK (num_nonnulls(browser_id, legacy_id) = 1),
    request jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    login_id text UNIQUE REFERENCES pyratite.login_flow(id) ON DELETE CASCADE,
    session_id uuid
);
CREATE INDEX oauth_authorization_request_expiry ON pyratite.oauth_authorization_request(expires_at);
