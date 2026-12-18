-- Run once on pre-vanish catalogs, before applying schema.sql.
BEGIN;
ALTER TABLE purge_outbox ADD COLUMN vanish_owner TEXT;
ALTER TABLE purge_outbox ADD COLUMN deletion_revision INTEGER;
COMMIT;
