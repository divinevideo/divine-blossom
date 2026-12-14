-- Run once on pre-vanish catalogs, before applying schema.sql.
BEGIN;
ALTER TABLE purge_outbox ADD COLUMN vanish_owner TEXT;
ALTER TABLE purge_outbox ADD COLUMN deletion_revision INTEGER;
INSERT OR IGNORE INTO blob_owners(owner, hash, uploaded)
SELECT lower(o.value), b.hash, b.uploaded
FROM blobs AS b, json_each(b.body, '$.owners') AS o;
COMMIT;
