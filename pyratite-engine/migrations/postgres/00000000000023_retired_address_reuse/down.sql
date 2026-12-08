-- Fail atomically if reuse has happened; never discard historical address IDs.
ALTER TABLE pyratite.address ADD CONSTRAINT address_directory_id_local_part_key
    UNIQUE (directory_id, local_part);
DROP INDEX pyratite.address_current_local_part_unique;
