-- Historical retired rows keep their UUID even when an operator explicitly
-- reuses a managed-directory name. Ordinary signup still rejects retired names.
ALTER TABLE surge.address DROP CONSTRAINT address_directory_id_local_part_key;
CREATE UNIQUE INDEX address_current_local_part_unique
    ON surge.address (directory_id, local_part) WHERE state <> 'retired';
