-- Without the column these rows would read as browser flows.
DELETE FROM login_flow WHERE direct_caller IS NOT NULL;
ALTER TABLE login_flow DROP COLUMN direct_caller;
