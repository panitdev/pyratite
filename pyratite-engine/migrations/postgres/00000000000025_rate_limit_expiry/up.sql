-- Old writers did not persist the duration. Allow one full longest default
-- window from migration (or insertion during a rolling deployment).
ALTER TABLE pyratite.rate_limit_window
    ADD COLUMN expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '1 hour');
CREATE INDEX rate_limit_window_expiry ON pyratite.rate_limit_window (expires_at);
