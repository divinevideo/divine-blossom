-- Run once on pre-versioned quarantine catalogs, before applying schema.sql.
BEGIN;
ALTER TABLE quarantine_holds ADD COLUMN version INTEGER NOT NULL DEFAULT 1 CHECK(version >= 1 AND version <= 9007199254740991);
ALTER TABLE quarantine_holds ADD COLUMN active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1));
COMMIT;
