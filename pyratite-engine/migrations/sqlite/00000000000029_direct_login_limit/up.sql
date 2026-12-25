CREATE INDEX login_flow_direct_expiry
    ON login_flow (identity_id, direct_caller, expires_at)
    WHERE direct_caller IS NOT NULL;
