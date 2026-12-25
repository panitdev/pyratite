CREATE INDEX login_flow_direct_expiry
    ON pyratite.login_flow (identity_id, direct_caller, expires_at)
    WHERE direct_caller IS NOT NULL;
