DROP INDEX browser_session_previous_token;
ALTER TABLE browser_session DROP COLUMN token_replaced_at;
ALTER TABLE browser_session DROP COLUMN previous_token_hash;
