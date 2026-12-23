-- The hash of the token in the flow's cookie, and whether a request has
-- carried it. From then on every request for the flow has to. Both keep their
-- defaults for flows without a cookie, such as those already open.
ALTER TABLE pyratite.login_flow ADD COLUMN flow_token_hash BYTEA;
ALTER TABLE pyratite.login_flow ADD COLUMN flow_token_required BOOLEAN NOT NULL DEFAULT FALSE;
