-- Who may complete a pending login that no browser started: 'provider' for
-- an in-process caller, 'service:<uuid>' for a service API token. NULL marks
-- a browser flow.
ALTER TABLE pyratite.login_flow ADD COLUMN direct_caller TEXT;
