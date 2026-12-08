-- Fail atomically if reuse has happened; never discard historical address IDs.
ALTER TABLE surge.address ADD CONSTRAINT address_directory_id_local_part_key
    UNIQUE (directory_id, local_part);
DROP INDEX surge.address_current_local_part_unique;
