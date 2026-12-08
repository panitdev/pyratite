-- Rollback cannot represent equal usernames in different directories, or an
-- identity without a held address. NOT NULL / UNIQUE fail rather than discard
-- or rename identities in either case. Diesel runs the migration atomically.
ALTER TABLE pyratite.identity ADD COLUMN username CITEXT;
UPDATE pyratite.identity AS identity
SET username = address.local_part
FROM pyratite.address AS address
WHERE address.identity_id = identity.id;
ALTER TABLE pyratite.identity
    ALTER COLUMN username SET NOT NULL,
    ADD CONSTRAINT identity_username_key UNIQUE (username);

DROP TABLE pyratite.address;
DROP TABLE pyratite.directory_role;
ALTER TABLE pyratite.identity
    DROP CONSTRAINT identity_id_directory_unique,
    DROP COLUMN directory_id;
ALTER TABLE pyratite.directory DROP CONSTRAINT directory_primary_domain_fkey;
DROP TABLE pyratite.domain;
DROP TABLE pyratite.directory;
DROP TYPE pyratite.name_policy;
