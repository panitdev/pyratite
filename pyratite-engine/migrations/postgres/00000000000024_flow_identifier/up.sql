ALTER TABLE pyratite.login_flow
    ADD COLUMN directory_id UUID REFERENCES pyratite.directory(id),
    ADD COLUMN username TEXT;
-- A non-null username marks an identified flow. Unknown/unverified domains
-- bind a null directory, so later credentials cannot fall back to any tenant.
ALTER TABLE pyratite.login_flow ADD CONSTRAINT flow_identifier_pair
    CHECK (directory_id IS NULL OR username IS NOT NULL);
