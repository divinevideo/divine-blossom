-- Production-capable SQL schema for Bunny Blossom edge runtime (libSQL / SQLite).
-- Atomic revision CAS on blobs + indexed owner table for cursor-paginated GET /list/<pubkey>.

CREATE TABLE IF NOT EXISTS blobs (
  hash TEXT PRIMARY KEY CHECK(length(hash) = 64),
  revision INTEGER NOT NULL CHECK(revision > 0),
  status TEXT NOT NULL,
  age_restricted INTEGER NOT NULL DEFAULT 0,
  held INTEGER NOT NULL DEFAULT 0,
  size INTEGER NOT NULL DEFAULT 0,
  mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
  uploaded INTEGER NOT NULL DEFAULT 0,
  owner TEXT NOT NULL DEFAULT '',
  transcode_status TEXT,
  transcode_generation INTEGER,
  transcript_status TEXT,
  transcript_generation INTEGER,
  gate TEXT,
  cleanup_pending INTEGER NOT NULL DEFAULT 0,
  body TEXT NOT NULL CHECK(json_valid(body))
);

CREATE INDEX IF NOT EXISTS idx_blobs_uploaded ON blobs(uploaded DESC, hash ASC);
CREATE INDEX IF NOT EXISTS idx_blobs_status ON blobs(status);
CREATE INDEX IF NOT EXISTS idx_blobs_cleanup ON blobs(cleanup_pending) WHERE cleanup_pending = 1;

CREATE TABLE IF NOT EXISTS blob_owners (
  owner TEXT NOT NULL CHECK(length(owner) = 64),
  hash TEXT NOT NULL CHECK(length(hash) = 64),
  uploaded INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (owner, hash)
);

CREATE INDEX IF NOT EXISTS idx_blob_owners_list ON blob_owners(owner, uploaded DESC, hash ASC);

CREATE TABLE IF NOT EXISTS quarantine_holds (
  hash TEXT NOT NULL CHECK(length(hash) = 64),
  hold_id TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1 CHECK(version >= 1 AND version <= 9007199254740991),
  active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (hash, hold_id)
);

CREATE TABLE IF NOT EXISTS subtitles (
  job_id TEXT PRIMARY KEY,
  video_sha256 TEXT NOT NULL CHECK(length(video_sha256) = 64),
  lang TEXT NOT NULL DEFAULT 'en',
  status TEXT NOT NULL,
  vtt_key TEXT,
  error TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_subtitles_hash ON subtitles(video_sha256, lang);

CREATE TABLE IF NOT EXISTS purge_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hash TEXT NOT NULL CHECK(length(hash) = 64),
  reason TEXT NOT NULL,
  delete_b2 INTEGER NOT NULL DEFAULT 0,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_retry_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  vanish_owner TEXT,
  deletion_revision INTEGER
);

CREATE INDEX IF NOT EXISTS idx_purge_outbox_due ON purge_outbox(next_retry_at, id);
CREATE INDEX IF NOT EXISTS idx_purge_outbox_vanish_due ON purge_outbox(vanish_owner, next_retry_at, id) WHERE vanish_owner IS NOT NULL;

CREATE TABLE IF NOT EXISTS vanish_cursors (
  owner TEXT PRIMARY KEY CHECK(length(owner) = 64),
  cursor TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

-- Repair pre-vanish and preview catalogs once, even if both outbox columns
-- already exist. Later imports must respect runtime owner removals.
BEGIN;
CREATE TABLE IF NOT EXISTS catalog_migrations (name TEXT PRIMARY KEY);
INSERT OR IGNORE INTO blob_owners(owner, hash, uploaded)
SELECT lower(o.value), b.hash, b.uploaded
FROM blobs AS b, json_each(b.body, '$.owners') AS o
WHERE NOT EXISTS (SELECT 1 FROM catalog_migrations WHERE name = 'vanish_owner_backfill_v1')
  AND json_type(b.body, '$.owners') = 'array'
  AND o.type = 'text'
  AND length(o.value) = 64
  AND lower(o.value) NOT GLOB '*[^0-9a-f]*';
INSERT OR IGNORE INTO blob_owners(owner, hash, uploaded)
SELECT lower(json_extract(b.body, '$.owner')), b.hash, b.uploaded
FROM blobs AS b
WHERE NOT EXISTS (SELECT 1 FROM catalog_migrations WHERE name = 'vanish_owner_backfill_v1')
  AND (json_type(b.body, '$.owners') IS NULL OR json_type(b.body, '$.owners') != 'array')
  AND json_type(b.body, '$.owner') = 'text'
  AND length(json_extract(b.body, '$.owner')) = 64
  AND lower(json_extract(b.body, '$.owner')) NOT GLOB '*[^0-9a-f]*';
INSERT OR IGNORE INTO catalog_migrations(name) VALUES ('vanish_owner_backfill_v1');
COMMIT;
