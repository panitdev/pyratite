-- The hash of the token the last login replaced, and when. Only signing out of
-- the whole browser accepts it, for a few minutes; both are cleared after.
ALTER TABLE browser_session ADD COLUMN previous_token_hash BLOB;
ALTER TABLE browser_session ADD COLUMN token_replaced_at TEXT;
CREATE INDEX browser_session_previous_token
    ON browser_session (previous_token_hash)
    WHERE previous_token_hash IS NOT NULL;
