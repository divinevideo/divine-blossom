-- Run once on pre-vanish catalogs, before applying schema.sql.
BEGIN;
ALTER TABLE purge_outbox ADD COLUMN vanish_owner TEXT;
ALTER TABLE purge_outbox ADD COLUMN deletion_revision INTEGER;
INSERT OR IGNORE INTO blob_owners(owner, hash, uploaded)
SELECT lower(o.value), b.hash, b.uploaded
FROM blobs AS b, json_each(b.body, '$.owners') AS o
WHERE json_type(b.body, '$.owners') = 'array'
  AND o.type = 'text'
  AND length(o.value) = 64
  AND lower(o.value) NOT GLOB '*[^0-9a-f]*';
INSERT OR IGNORE INTO blob_owners(owner, hash, uploaded)
SELECT lower(json_extract(b.body, '$.owner')), b.hash, b.uploaded
FROM blobs AS b
WHERE (json_type(b.body, '$.owners') IS NULL OR json_type(b.body, '$.owners') != 'array')
  AND json_type(b.body, '$.owner') = 'text'
  AND length(json_extract(b.body, '$.owner')) = 64
  AND lower(json_extract(b.body, '$.owner')) NOT GLOB '*[^0-9a-f]*';
COMMIT;
