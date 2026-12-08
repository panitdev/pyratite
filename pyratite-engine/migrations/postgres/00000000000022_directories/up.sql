-- This is the deployment's default directory, not a product-specific tenant.
-- Keep this UUID stable: other services use it to backfill their directory IDs.
-- No environment variables or domain names are read during migration.
CREATE TYPE pyratite.name_policy AS ENUM ('slug', 'dotted');

CREATE TABLE pyratite.directory (
    id UUID PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('open', 'managed')),
    primary_domain CITEXT,
    signup_policy TEXT NOT NULL DEFAULT 'admin_only'
        CHECK (signup_policy IN ('self_service', 'invite_only', 'admin_only')),
    name_policy pyratite.name_policy NOT NULL DEFAULT 'slug'
);

CREATE TABLE pyratite.domain (
    name CITEXT PRIMARY KEY,
    directory_id UUID NOT NULL UNIQUE REFERENCES pyratite.directory(id),
    verified_at TIMESTAMPTZ,
    challenge TEXT,
    -- The composite key lets primary_domain reference its own directory only.
    UNIQUE (name, directory_id)
);

ALTER TABLE pyratite.directory
    ADD CONSTRAINT directory_primary_domain_fkey
    FOREIGN KEY (primary_domain, id) REFERENCES pyratite.domain(name, directory_id);

INSERT INTO pyratite.directory (id, kind, signup_policy, name_policy)
VALUES ('00000000-0000-0000-0000-000000000001', 'open', 'self_service', 'slug');

ALTER TABLE pyratite.identity ADD COLUMN directory_id UUID
    REFERENCES pyratite.directory(id);
UPDATE pyratite.identity SET directory_id = '00000000-0000-0000-0000-000000000001';
ALTER TABLE pyratite.identity
    ALTER COLUMN directory_id SET NOT NULL,
    ADD CONSTRAINT identity_id_directory_unique UNIQUE (id, directory_id);
CREATE INDEX idx_identity_directory ON pyratite.identity(directory_id);

CREATE TABLE pyratite.directory_role (
    identity_id UUID NOT NULL,
    directory_id UUID NOT NULL REFERENCES pyratite.directory(id),
    role TEXT NOT NULL,
    PRIMARY KEY (identity_id, directory_id, role),
    FOREIGN KEY (identity_id, directory_id)
        REFERENCES pyratite.identity(id, directory_id) ON DELETE CASCADE
);
CREATE INDEX idx_directory_role_directory ON pyratite.directory_role(directory_id);

CREATE TABLE pyratite.address (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    directory_id UUID NOT NULL REFERENCES pyratite.directory(id),
    local_part CITEXT NOT NULL,
    identity_id UUID UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('active', 'reserved', 'retired')),
    UNIQUE (directory_id, local_part),
    -- A held address must belong to the holder's directory. Before deleting
    -- an identity, callers must retire and unbind its address, preserving its ID.
    FOREIGN KEY (identity_id, directory_id)
        REFERENCES pyratite.identity(id, directory_id),
    CHECK (identity_id IS NULL OR state = 'active')
);

INSERT INTO pyratite.address (directory_id, local_part, identity_id, state)
SELECT directory_id, username, id, 'active' FROM pyratite.identity;

-- Match the existing Username reserved list exactly. A legacy collision
-- intentionally fails the migration rather than dropping a user or reservation.
INSERT INTO pyratite.address (directory_id, local_part, state)
SELECT '00000000-0000-0000-0000-000000000001', name, 'reserved'
FROM unnest(ARRAY[
    'abuse', 'admin', 'administrator', 'autoconfig', 'autodiscover', 'ftp',
    'hostmaster', 'info', 'mailer-daemon', 'marketing', 'no-reply', 'noc',
    'noreply', 'postmaster', 'pyratite', 'root', 'sales', 'security', 'spam',
    'support', 'sysadmin', 'usenet', 'uucp', 'webmaster', 'www'
]) AS names(name);

ALTER TABLE pyratite.identity DROP COLUMN username;
