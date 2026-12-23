DROP INDEX pyratite.browser_session_previous_token;
ALTER TABLE pyratite.browser_session DROP COLUMN token_replaced_at;
ALTER TABLE pyratite.browser_session DROP COLUMN previous_token_hash;
