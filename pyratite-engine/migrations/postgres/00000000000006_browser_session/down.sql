ALTER TABLE pyratite.browser_session DROP CONSTRAINT browser_session_default_fk;
DROP TABLE pyratite.browser_session_account;
DROP FUNCTION pyratite.clear_removed_browser_default();
DROP TABLE pyratite.browser_session;
ALTER TABLE pyratite.session DROP CONSTRAINT session_id_identity_unique;
