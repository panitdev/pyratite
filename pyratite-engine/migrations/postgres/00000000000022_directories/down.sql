-- Rollback cannot represent equal usernames in different directories, or an
-- identity without a held address. NOT NULL / UNIQUE fail rather than discard
-- or rename identities in either case. Diesel runs the migration atomically.
ALTER TABLE surge.identity ADD COLUMN username CITEXT;
UPDATE surge.identity AS identity
SET username = address.local_part
FROM surge.address AS address
WHERE address.identity_id = identity.id;
ALTER TABLE surge.identity
    ALTER COLUMN username SET NOT NULL,
    ADD CONSTRAINT identity_username_key UNIQUE (username);

DROP TABLE surge.address;
DROP TABLE surge.directory_role;
ALTER TABLE surge.identity
    DROP CONSTRAINT identity_id_directory_unique,
    DROP COLUMN directory_id;
ALTER TABLE surge.directory DROP CONSTRAINT directory_primary_domain_fkey;
DROP TABLE surge.domain;
DROP TABLE surge.directory;
DROP TYPE surge.name_policy;
