#!/usr/bin/env python3
"""Unit tests for Fastly KV -> Bunny SQL metadata migration."""

import io
import json
import re
import sqlite3
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

import migrate_kv_to_sql
from migrate_kv_to_sql import (
    extract_active_quarantine_holds,
    fetch_fastly_kv_entries,
    list_fastly_kv_keys,
    migrate_entries,
    parse_unix_ts,
    transform_kv_blob,
)

H1 = "a" * 64
H2 = "b" * 64
OWNER = "c" * 64


class MigrateKvToSqlTests(unittest.TestCase):
    def test_vanish_preflight_finds_ownerless_reservations_before_and_after_backfill(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        schema = Path(__file__).with_name("schema.sql").read_text()
        db.executescript(schema.split("-- Repair pre-vanish")[0])
        gate = "00000000-0000-4000-8000-000000000001"
        rows = [
            (H1, gate, 0, {"gate": gate, "owner": OWNER, "owners": []}),
            (H2, None, 0, {"gate": gate, "owners": []}),
            ("d" * 64, gate, 0, {"owners": []}),
            ("1" * 64, None, 1, {"gate": None, "owners": [], "status": "deleted", "cleanupPending": True}),
            ("2" * 64, None, 0, {"gate": None, "owners": [], "status": "deleted", "cleanupPending": True}),
            ("3" * 64, None, 1, {"gate": None, "owners": [], "status": "deleted", "cleanupPending": False}),
            ("4" * 64, None, 1, {"gate": None, "owners": [OWNER], "status": "deleted", "cleanupPending": True}),
            ("e" * 64, gate, 0, {"gate": gate, "owner": OWNER}),
            ("f" * 64, gate, 0, {"gate": gate, "owners": [OWNER]}),
            ("0" * 64, None, 0, {"gate": None, "owners": [], "status": "deleted", "cleanupPending": False}),
        ]
        db.executemany(
            "INSERT INTO blobs(hash, revision, status, gate, cleanup_pending, body) VALUES (?, 1, ?, ?, ?, ?)",
            [(h, body.get("status", "pending"), g, cp, json.dumps(body)) for h, g, cp, body in rows],
        )
        preflight = Path(__file__).with_name("preflight_vanish.sql").read_text()
        for step in ("before", "after"):
            with self.subTest(step=step):
                self.assertCountEqual(
                    db.execute(preflight).fetchall(),
                    [(H1,), (H2,), ("d" * 64,), ("1" * 64,), ("2" * 64,), ("3" * 64,)],
                )
            db.executescript(schema)

    def test_vanish_preflight_flags_column_and_body_gate_disagreements(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        schema = Path(__file__).with_name("schema.sql").read_text()
        db.executescript(schema)
        gate = "00000000-0000-4000-8000-000000000001"
        other_gate = "00000000-0000-4000-8000-000000000002"
        col_only = "a" * 64
        body_only = "b" * 64
        mismatched = "d" * 64
        both_empty = "1" * 64
        col_empty = "2" * 64
        body_empty = "3" * 64
        body_non_string = "4" * 64
        consistent_gated = "e" * 64
        consistent_ungated = "f" * 64
        rows = [
            (col_only, gate, {"gate": None, "owner": OWNER, "owners": [OWNER], "status": "pending"}),
            (body_only, None, {"gate": gate, "owner": OWNER, "owners": [OWNER], "status": "pending"}),
            (mismatched, gate, {"gate": other_gate, "owner": OWNER, "owners": [OWNER], "status": "pending"}),
            (both_empty, "", {"gate": "", "owner": OWNER, "owners": [OWNER], "status": "active"}),
            (col_empty, "", {"gate": None, "owner": OWNER, "owners": [OWNER], "status": "active"}),
            (body_empty, None, {"gate": "", "owner": OWNER, "owners": [OWNER], "status": "active"}),
            (body_non_string, None, {"gate": 123, "owner": OWNER, "owners": [OWNER], "status": "active"}),
            (consistent_gated, gate, {"gate": gate, "owner": OWNER, "owners": [OWNER], "status": "pending"}),
            (consistent_ungated, None, {"gate": None, "owner": OWNER, "owners": [OWNER], "status": "active"}),
        ]
        db.executemany(
            "INSERT INTO blobs(hash, revision, status, gate, cleanup_pending, body) VALUES (?, 1, ?, ?, 0, ?)",
            [(h, body["status"], g, json.dumps(body)) for h, g, body in rows],
        )
        db.executemany(
            "INSERT INTO blob_owners(owner, hash, uploaded) VALUES (?, ?, 1700000000)",
            [(OWNER, h) for h, _, _ in rows],
        )
        preflight = Path(__file__).with_name("preflight_vanish.sql").read_text()
        self.assertCountEqual(
            db.execute(preflight).fetchall(),
            [
                (col_only,),
                (body_only,),
                (mismatched,),
                (both_empty,),
                (col_empty,),
                (body_empty,),
                (body_non_string,),
            ],
        )

    def test_vanish_preflight_flags_orphan_blob_owners_without_blobs(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        schema = Path(__file__).with_name("schema.sql").read_text()
        db.executescript(schema.split("-- Repair pre-vanish")[0])
        orphan_hash = "9" * 64
        valid_hash = "8" * 64
        db.execute(
            "INSERT INTO blobs(hash, revision, status, gate, cleanup_pending, body) VALUES (?, 1, 'active', NULL, 0, ?)",
            (valid_hash, json.dumps({"gate": None, "owner": OWNER, "owners": [OWNER], "status": "active"})),
        )
        db.executemany(
            "INSERT INTO blob_owners(owner, hash, uploaded) VALUES (?, ?, 1700000000)",
            [(OWNER, valid_hash), (OWNER, orphan_hash)],
        )
        preflight = Path(__file__).with_name("preflight_vanish.sql").read_text()
        for step in ("before", "after"):
            with self.subTest(step=step):
                self.assertEqual(db.execute(preflight).fetchall(), [(orphan_hash,)])
            db.executescript(schema)

    def test_vanish_preflight_flags_stale_blob_owners_not_in_canonical_owners(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        schema = Path(__file__).with_name("schema.sql").read_text()
        db.executescript(schema.split("-- Repair pre-vanish")[0])
        owner_a = "a" * 64
        owner_b = "b" * 64
        held_hash = "1" * 64
        singular_stale_hash = "2" * 64
        singular_valid_hash = "3" * 64
        detached_hash = "4" * 64
        db.executemany(
            "INSERT INTO blobs(hash, revision, status, held, gate, cleanup_pending, body) VALUES (?, 1, ?, ?, NULL, 0, ?)",
            [
                (
                    held_hash,
                    "active",
                    1,
                    json.dumps({"gate": None, "held": True, "owner": owner_b, "owners": [owner_b], "status": "active"}),
                ),
                (
                    singular_stale_hash,
                    "active",
                    0,
                    json.dumps({"gate": None, "owner": owner_b, "status": "active"}),
                ),
                (
                    singular_valid_hash,
                    "active",
                    0,
                    json.dumps({"gate": None, "owner": owner_b, "status": "active"}),
                ),
                (
                    detached_hash,
                    "deleted",
                    0,
                    json.dumps({"gate": None, "owner": owner_a, "owners": [], "status": "deleted"}),
                ),
            ],
        )
        db.executemany(
            "INSERT INTO blob_owners(owner, hash, uploaded) VALUES (?, ?, 1700000000)",
            [
                (owner_a, held_hash),
                (owner_a, singular_stale_hash),
                (owner_b, singular_valid_hash),
                (owner_a, detached_hash),
            ],
        )
        preflight = Path(__file__).with_name("preflight_vanish.sql").read_text()
        expected = [(held_hash,), (singular_stale_hash,), (detached_hash,)]
        for step in ("before", "after"):
            with self.subTest(step=step):
                self.assertEqual(db.execute(preflight).fetchall(), expected)
                self.assertEqual(
                    db.execute("SELECT held FROM blobs WHERE hash = ?", (held_hash,)).fetchone(),
                    (1,),
                )
            db.executescript(schema)
        self.assertEqual(
            db.execute(
                "SELECT owner FROM blob_owners WHERE hash = ? ORDER BY owner",
                (held_hash,),
            ).fetchall(),
            [(owner_a,), (owner_b,)],
        )

    def test_parse_unix_ts(self) -> None:
        self.assertEqual(parse_unix_ts(1700000000), 1700000000)
        self.assertEqual(parse_unix_ts("2026-11-21T06:34:42Z"), 1795242882)
        self.assertEqual(parse_unix_ts("invalid"), 0)

    def test_transform_and_migrate_sqlite_idempotent(self) -> None:
        entries = [
            (
                f"blob:{H1}",
                {
                    "sha256": H1,
                    "size": 12345,
                    "type": "video/mp4",
                    "uploaded": "2026-11-21T06:34:42Z",
                    "owner": OWNER,
                    "status": "active",
                    "transcode_status": "complete",
                    "transcode_generation": 42,
                    "dim": "720x1280",
                },
            ),
            (
                f"blob:{H2}",
                {
                    "sha256": H2,
                    "size": 999,
                    "type": "video/mp4",
                    "uploaded": "2026-11-21T06:35:00Z",
                    "owner": OWNER,
                    "status": "age_restricted",
                },
            ),
            ("list:" + OWNER, {"hashes": [H1, H2]}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "blossom.db"
            summary1 = migrate_entries(entries, tombstones={H2}, sqlite_path=db_path)
            self.assertEqual(summary1, {"transformed": 2, "written": 2, "skipped": 1})

            # Idempotent re-run
            summary2 = migrate_entries(entries, tombstones={H2}, sqlite_path=db_path)
            self.assertEqual(summary2, {"transformed": 2, "written": 2, "skipped": 1})

            conn = sqlite3.connect(str(db_path))
            try:
                rows = conn.execute("SELECT hash, status, held, transcode_status FROM blobs ORDER BY hash").fetchall()
                self.assertEqual(rows, [
                    (H1, "active", 0, "complete"),
                    (H2, "deleted", 1, None),
                ])
                owners = conn.execute("SELECT owner, hash FROM blob_owners ORDER BY hash").fetchall()
                self.assertEqual(owners, [(OWNER, H1), (OWNER, H2)])
            finally:
                conn.close()

    def test_upgrade_preserves_queued_work_and_indexes_existing_holds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "catalog.db"
            conn = sqlite3.connect(path)
            schema = Path(__file__).with_name("schema.sql").read_text()
            conn.executescript(schema.split("CREATE TABLE IF NOT EXISTS purge_outbox")[0])
            conn.executescript("""
                CREATE TABLE purge_outbox(id INTEGER PRIMARY KEY AUTOINCREMENT, hash TEXT,
                  reason TEXT, delete_b2 INTEGER, attempts INTEGER, next_retry_at INTEGER,
                  created_at INTEGER);
            """)
            with conn:
                conn.execute("INSERT INTO purge_outbox(hash,reason) VALUES (?, 'delete')", (H1,))
                conn.execute("INSERT INTO blobs(hash, revision, status, held, body) VALUES (?,1,'deleted',1,?)",
                             (H2, json.dumps({"owners": [OWNER]})))
                legacy_owner = "d" * 64
                detached_owner = "e" * 64
                h3 = "3" * 64
                h4 = "4" * 64
                conn.execute(
                    "INSERT INTO blobs(hash, revision, status, held, body) VALUES (?,1,'deleted',1,?)",
                    (h3, json.dumps({"owner": legacy_owner.upper()})),
                )
                conn.execute(
                    "INSERT INTO blobs(hash, revision, status, held, body) VALUES (?,1,'deleted',0,?)",
                    (h4, json.dumps({"owners": [], "owner": detached_owner})),
                )
            conn.close()
            migrate_entries([], sqlite_path=path)
            conn = sqlite3.connect(path)
            try:
                self.assertEqual(conn.execute("SELECT hash, vanish_owner, deletion_revision FROM purge_outbox").fetchall(), [(H1, None, None)])
                self.assertEqual(
                    conn.execute("SELECT owner, hash FROM blob_owners ORDER BY owner, hash").fetchall(),
                    [(OWNER, H2), (legacy_owner, h3)],
                )
            finally:
                conn.close()

    def test_null_fence_rejects_case_aliases_before_backup_or_live_import(self):
        fence = (f"blob:{H1}", None)
        stale = (f"blob:{H1.upper()}", {"owner": OWNER, "status": "active"})
        for pairs in ((fence, stale), (stale, fence)):
            values = dict(pairs)
            for backup in (values, {"data": values, "count": 2}):
                with self.subTest(keys=list(values), wrapped="data" in backup), tempfile.TemporaryDirectory() as folder:
                    path = Path(folder) / "backup.json"
                    path.write_text(json.dumps(backup))
                    with self.assertRaisesRegex(ValueError, "duplicate"):
                        migrate_kv_to_sql.read_kv_backup(path, quarantine_only=False)
            responses = [io.BytesIO(json.dumps(value).encode()) for value in values.values()]
            with self.subTest(live=list(values)), mock.patch.object(
                migrate_kv_to_sql, "list_fastly_kv_keys", return_value=list(values)
            ), mock.patch("urllib.request.urlopen", side_effect=responses):
                with self.assertRaisesRegex(ValueError, "duplicate|noncanonical"):
                    fetch_fastly_kv_entries("store", "synthetic")

    def test_reject_exact_duplicate_json_keys_before_discarding_fence(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "backup.json"
            key = json.dumps(f"blob:{H1}")
            path.write_text("{" + key + ":null," + key + ":{}}")
            with self.assertRaisesRegex(ValueError, "duplicate"):
                migrate_kv_to_sql.read_kv_backup(path, quarantine_only=False)

    def test_reject_duplicate_normalized_blob_keys_before_sql_writes(self):
        entries = [(f"blob:{H1}", {"owner": OWNER, "status": "active"}),
                   (f"blob:{H1.upper()}", {"owner": "d" * 64, "status": "active"})]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "catalog.db"
            with self.assertRaisesRegex(ValueError, "duplicate"):
                migrate_entries(entries, sqlite_path=path)
            self.assertFalse(path.exists())

    def test_remote_sql_batch_rolls_back_partial_owner_writes_and_checks_tombstones(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        db.executescript(Path(__file__).with_name("schema.sql").read_text())

        def pipeline(req, timeout):
            batch, close = json.loads(req.data)["requests"]
            self.assertEqual((batch["type"], close["type"]), ("batch", "close"))
            results, errors = [], []
            for step in batch["batch"]["steps"]:
                cond = step.get("condition")
                if cond:
                    check = cond.get("cond", cond)
                    self.assertEqual(check["type"], "ok")
                    ok = results[check["step"]] is not None
                    if ok == (cond["type"] == "not"):
                        results.append(None)
                        errors.append(None)
                        continue
                stmt = step["stmt"]
                args = [arg.get("value") for arg in stmt.get("args", [])]
                try:
                    rows = db.execute(stmt["sql"], args).fetchall()
                    results.append({"rows": rows})
                    errors.append(None)
                except sqlite3.Error as exc:
                    results.append(None)
                    errors.append({"message": str(exc)})
            result = {"step_results": results, "step_errors": errors}
            return io.BytesIO(json.dumps({"results": [
                {"type": "ok", "response": {"type": "batch", "result": result}},
                {"type": "ok", "response": {"type": "close"}},
            ]}).encode())

        options = dict(sql_url="https://catalog.invalid", sql_token="synthetic",
                       tombstones={H1}, refs_by_hash={H1: [OWNER, "d" * 64]})
        db.execute("""CREATE TRIGGER interrupt_owner BEFORE INSERT ON blob_owners
                      WHEN NEW.owner LIKE 'd%' BEGIN SELECT RAISE(ABORT, 'interrupted'); END""")
        with mock.patch("urllib.request.urlopen", side_effect=pipeline):
            with self.assertRaisesRegex(RuntimeError, "libSQL"):
                migrate_entries([], **options)
            self.assertFalse(db.in_transaction)
            self.assertEqual(db.execute("SELECT * FROM blob_owners").fetchall(), [])
            self.assertEqual(db.execute("SELECT * FROM blobs").fetchall(), [])
            db.execute("DROP TRIGGER interrupt_owner")
            migrate_entries([], **options)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM blob_owners").fetchone(), (2,))
            db.execute("DELETE FROM blob_owners")
            # Put a conflicting tombstone (H1) and a brand-new blob (H2) in the
            # same remote batch: the conflict must abort and ROLLBACK before COMMIT
            # so H2 and its owner are absent afterward.
            new_blob = (f"blob:{H2}", {"owner": OWNER, "status": "active", "uploaded": 1700000001})
            with self.assertRaisesRegex(RuntimeError, "reconcile"):
                migrate_entries([new_blob], **options)
            self.assertFalse(db.in_transaction)
            self.assertEqual(db.execute("SELECT hash FROM blobs WHERE hash = ?", (H2,)).fetchall(), [])
            self.assertEqual(db.execute("SELECT owner FROM blob_owners WHERE hash = ?", (H2,)).fetchall(), [])
            remote = dict(sql_url="https://catalog.invalid", sql_token="synthetic")
            migrate_entries([new_blob], **remote)
            now_private = (new_blob[0], {**new_blob[1], "owner_private": True})
            with self.assertRaisesRegex(RuntimeError, "owner-only"):
                migrate_entries([now_private], **remote)

    def test_index_embedded_owners_alongside_primary_and_refs(self):
        shared, ref = "d" * 64, "e" * 64
        raw = {"owner": OWNER, "owners": [shared.upper(), OWNER], "status": "active"}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "catalog.db"
            migrate_entries([(f"blob:{h}", raw) for h in (H1, H2)], sqlite_path=path,
                            tombstones={H2}, refs_by_hash={H2: [shared, ref]})
            conn = sqlite3.connect(path)
            try:
                for h, expected in ((H1, [OWNER, shared]), (H2, [OWNER, shared, ref])):
                    row = conn.execute("SELECT body FROM blobs WHERE hash = ?", (h,)).fetchone()
                    self.assertEqual(json.loads(row[0])["owners"], expected)
                    indexed = conn.execute("SELECT owner FROM blob_owners WHERE hash = ? ORDER BY owner", (h,))
                    self.assertEqual([r[0] for r in indexed], expected)
            finally:
                conn.close()
        for bad in (shared, ["invalid"], [None]):
            with self.assertRaisesRegex(ValueError, "ownership references"):
                transform_kv_blob(f"blob:{H1}", {"owner": OWNER, "status": "active", "owners": bad})

    def test_missing_or_blank_status_rejected_unless_tombstoned(self):
        for bad_meta in (
            {"owner": OWNER, "uploaded": 123},
            {"owner": OWNER, "uploaded": 123, "status": None},
            {"owner": OWNER, "uploaded": 123, "status": ""},
            {"owner": OWNER, "uploaded": 123, "status": "   "},
            {"owner": OWNER, "uploaded": 123, "status": 123},
        ):
            with self.subTest(meta=bad_meta), self.assertRaisesRegex(
                ValueError, "missing blob status"
            ):
                transform_kv_blob(f"blob:{H1}", bad_meta)
        # Authoritative tombstone still overrides missing status and preserves owners.
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "catalog.db"
            migrate_entries(
                [(f"blob:{H1}", {"owner": OWNER, "uploaded": 123})],
                sqlite_path=path,
                tombstones={H1},
            )
            conn = sqlite3.connect(path)
            try:
                status, held, body = conn.execute(
                    "SELECT status, held, body FROM blobs WHERE hash = ?", (H1,)
                ).fetchone()
                self.assertEqual((status, held), ("deleted", 1))
                self.assertEqual(json.loads(body)["owners"], [OWNER])
            finally:
                conn.close()

    def test_owner_private_media_imports_as_owner_only(self):
        # No state may import as something a stranger can read, or lift a moderation decision.
        expected = {
            "active": "restricted",
            "pending": "restricted",
            "age_restricted": "restricted",
            "restricted": "restricted",
            "banned": "banned",
            "deleted": "deleted",
        }
        for source, status in expected.items():
            with self.subTest(source=source):
                meta = {"owner": OWNER, "status": source, "uploaded": 123, "owner_private": True}
                rec = transform_kv_blob(f"blob:{H1}", meta)
                assert rec is not None
                self.assertEqual((rec["status"], rec["ownerPrivate"]), (status, True))
                public = transform_kv_blob(f"blob:{H1}", {**meta, "owner_private": False})
                assert public is not None
                self.assertEqual(public["status"], source)
                self.assertNotIn("ownerPrivate", public)
        for corrupt in (None, "true", 1):
            with self.subTest(corrupt=corrupt), self.assertRaisesRegex(ValueError, "owner_private"):
                transform_kv_blob(
                    f"blob:{H1}", {"owner": OWNER, "status": "active", "owner_private": corrupt}
                )

    def test_import_aborts_when_a_seeded_row_became_owner_private(self):
        public = {"owner": OWNER, "status": "active", "uploaded": 123}
        private = {**public, "owner_private": True}
        with tempfile.TemporaryDirectory() as folder:
            stale = Path(folder) / "stale.db"
            migrate_entries([(f"blob:{H1}", public)], sqlite_path=stale)
            with self.assertRaisesRegex(RuntimeError, "owner-only"):
                migrate_entries([(f"blob:{H1}", private)], sqlite_path=stale)
            fresh = Path(folder) / "fresh.db"
            for _ in range(2):
                migrate_entries([(f"blob:{H1}", private)], sqlite_path=fresh)
            conn = sqlite3.connect(fresh)
            try:
                status, body = conn.execute("SELECT status, body FROM blobs").fetchone()
                self.assertEqual((status, json.loads(body)["status"]), ("restricted", "restricted"))
            finally:
                conn.close()

    def test_malformed_primary_owner_rejected_even_with_valid_co_owner(self):
        co_owner = "f" * 64
        bad_records: list[dict[str, object]] = [
            {"owner": [OWNER], "status": "active", "uploaded": 123},
            {"owner": "not-a-pubkey", "status": "active", "uploaded": 123},
            {"owner": 123, "status": "active", "uploaded": 123},
            {"owner": {"pubkey": OWNER}, "status": "active", "uploaded": 123},
            {"owner": None, "status": "active", "uploaded": 123},
            {"owner": "", "status": "active", "uploaded": 123},
            {"owner": "   ", "status": "active", "uploaded": 123},
            {"status": "active", "uploaded": 123},
            {"status": "deleted", "uploaded": 123},
        ]
        for raw_meta in bad_records:
            with self.subTest(meta=raw_meta), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "catalog.db"
                with self.assertRaisesRegex(ValueError, "invalid primary owner"):
                    migrate_entries(
                        [(f"blob:{H1}", raw_meta)],
                        sqlite_path=path,
                        refs_by_hash={H1: [co_owner]},
                    )
                self.assertFalse(path.exists())
        # Tombstone-only records legitimately lacking `owner` (or with empty/None `owner`) still import.
        for ok_meta in ({"status": "deleted"}, {"owner": "", "status": "deleted"}, {"owner": None, "status": "deleted"}):
            with self.subTest(ok_meta=ok_meta):
                rec = transform_kv_blob(f"blob:{H1}", ok_meta, extra_owners=[co_owner], is_tombstone=True)
                self.assertIsNotNone(rec)
                assert rec is not None
                self.assertEqual(rec["owners"], [co_owner])

    def test_reconcile_older_sql_import_missing_tombstone_owners_without_reattaching(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "catalog.db"
            # Previous importer emitted held, deleted rows with an empty owners array.
            migrate_entries([], tombstones={H1}, sqlite_path=path)
            source = dict(tombstones={H1}, refs_by_hash={H1: [OWNER]})
            with self.assertRaisesRegex(RuntimeError, "reconcile"):
                migrate_entries([], sqlite_path=path, **source)
            conn = sqlite3.connect(path)
            try:
                self.assertEqual(conn.execute("SELECT owner FROM blob_owners").fetchall(), [])
                self.assertEqual(json.loads(conn.execute("SELECT body FROM blobs").fetchone()[0])["owners"], [])
            finally:
                conn.close()
            fresh = Path(folder) / "rebuilt.db"
            migrate_entries([], sqlite_path=fresh, **source)
            migrate_entries([], sqlite_path=fresh, **source)
            conn = sqlite3.connect(fresh)
            try:
                self.assertEqual(conn.execute("SELECT owner FROM blob_owners").fetchall(), [(OWNER,)])
            finally:
                conn.close()

    def test_preview_and_already_upgraded_catalogs_repair_missing_owner_indexes(self):
        schema = Path(__file__).with_name("schema.sql").read_text().split("-- Repair pre-vanish")[0]
        for preview in (True, False):
            with self.subTest(preview=preview), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "catalog.db"
                conn = sqlite3.connect(path)
                with conn:
                    conn.executescript(schema)
                    if preview:
                        conn.execute("ALTER TABLE purge_outbox DROP COLUMN deletion_revision")
                    for h, body in ((H1, {"owner": OWNER}), (H2, {"owners": [], "owner": OWNER})):
                        conn.execute(
                            "INSERT INTO blobs(hash, revision, status, held, body) VALUES (?,1,'deleted',1,?)",
                            (h, json.dumps(body)),
                        )
                conn.close()
                migrate_entries([], sqlite_path=path)
                migrate_entries([], sqlite_path=path)
                conn = sqlite3.connect(path)
                try:
                    conn.execute("SELECT vanish_owner, deletion_revision FROM purge_outbox")
                    self.assertEqual(conn.execute("SELECT owner, hash FROM blob_owners").fetchall(), [(OWNER, H1)])
                finally:
                    conn.close()

    def test_higher_revision_preserves_deleted_owner_removal(self) -> None:
        entries = [
            (
                f"blob:{H1}",
                {
                    "sha256": H1,
                    "size": 123,
                    "type": "video/mp4",
                    "uploaded": 1700000000,
                    "owner": OWNER,
                    "status": "active",
                },
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "blossom.db"
            migrate_entries(entries, sqlite_path=db_path)

            # Simulate newer runtime promotion at revision 1 (e.g. FastlyKvOverlayCatalog ban/delete)
            conn = sqlite3.connect(str(db_path))
            try:
                with conn:
                    conn.execute("UPDATE blobs SET revision = 1, status = 'deleted' WHERE hash = ?", (H1,))
                    conn.execute("DELETE FROM blob_owners WHERE hash = ?", (H1,))
            finally:
                conn.close()

            # Re-running migration must NOT clobber runtime revision 1 rows or re-insert blob_owners
            migrate_entries(entries, sqlite_path=db_path)
            conn = sqlite3.connect(str(db_path))
            try:
                row = conn.execute("SELECT revision, status FROM blobs WHERE hash = ?", (H1,)).fetchone()
                self.assertEqual(row, (1, "deleted"))
                owners = conn.execute("SELECT owner FROM blob_owners WHERE hash = ?", (H1,)).fetchall()
                self.assertEqual(owners, [])
            finally:
                conn.close()

    def test_tombstone_only_and_refs_co_owners(self) -> None:
        co_owner = "d" * 64
        tomb_only = "e" * 64
        stale_tomb = "f" * 64
        entries = [
            (
                f"blob:{H1}",
                {
                    "sha256": H1,
                    "size": 100,
                    "type": "video/mp4",
                    "uploaded": 1700000000,
                    "owner": OWNER,
                    "status": "active",
                },
            ),
            (
                f"blob:{stale_tomb}",
                {
                    "sha256": stale_tomb,
                    "size": 50,
                    "type": "video/mp4",
                    "uploaded": 1700000005,
                    "owner": OWNER,
                    "status": "legacy_unknown",
                },
            ),
        ]
        # Without a tombstone, require reconciliation instead of silently dropping an owned row.
        with self.assertRaisesRegex(ValueError, "unrecognized blob status"):
            migrate_entries(entries, dry_run=True)
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "blossom.db"
            summary = migrate_entries(
                entries,
                tombstones={tomb_only, stale_tomb},
                refs_by_hash={H1: [co_owner], tomb_only: [co_owner], stale_tomb: [co_owner]},
                sqlite_path=db_path,
            )
            self.assertEqual(summary, {"transformed": 3, "written": 3, "skipped": 0})
            conn = sqlite3.connect(str(db_path))
            try:
                owners = conn.execute("SELECT owner FROM blob_owners WHERE hash = ? ORDER BY owner", (H1,)).fetchall()
                self.assertEqual(owners, [(OWNER,), (co_owner,)])
                tomb = conn.execute("SELECT status, held FROM blobs WHERE hash = ?", (tomb_only,)).fetchone()
                self.assertEqual(tomb, ("deleted", 1))
                tomb_owners = conn.execute("SELECT owner FROM blob_owners WHERE hash = ? ORDER BY owner", (tomb_only,)).fetchall()
                self.assertEqual(tomb_owners, [(co_owner,)])
                stale = conn.execute("SELECT status, held FROM blobs WHERE hash = ?", (stale_tomb,)).fetchone()
                self.assertEqual(stale, ("deleted", 1))
                stale_owners = conn.execute("SELECT owner FROM blob_owners WHERE hash = ? ORDER BY owner", (stale_tomb,)).fetchall()
                self.assertEqual(stale_owners, [(OWNER,), (co_owner,)])
            finally:
                conn.close()

    def test_list_fastly_kv_keys_strips_colon_prefix_and_filters_client_side(self) -> None:
        seen_urls: list[str] = []

        class _FakeResp:
            def __init__(self, payload: dict) -> None:
                self._raw = json.dumps(payload).encode()

            def read(self) -> bytes:
                return self._raw

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        def fake_urlopen(req, timeout=20):
            seen_urls.append(req.full_url)
            return _FakeResp({"data": [f"quarantine:v1:{H1}", f"quarantine_other:{H2}"], "meta": {}})

        with mock.patch.object(migrate_kv_to_sql.urllib.request, "urlopen", side_effect=fake_urlopen):
            keys = list_fastly_kv_keys("store123", "tok", prefix="quarantine:v1:")
        self.assertEqual(keys, [f"quarantine:v1:{H1}"])
        self.assertEqual(len(seen_urls), 1)
        self.assertIn("prefix=quarantine&", seen_urls[0])
        self.assertNotIn("prefix=quarantine%3A", seen_urls[0])

    def test_fetch_fastly_kv_entries_fails_closed_on_5xx_and_skips_null_fence(self) -> None:
        class _FakeResp:
            def __init__(self, text: str) -> None:
                self._raw = text.encode()

            def read(self) -> bytes:
                return self._raw

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        with mock.patch.object(migrate_kv_to_sql, "list_fastly_kv_keys", return_value=[f"blob:{H1}"]):
            with mock.patch.object(migrate_kv_to_sql.urllib.request, "urlopen", return_value=_FakeResp("null")):
                self.assertEqual(fetch_fastly_kv_entries("store123", "tok", prefix="blob:"), [])

            err = urllib.error.HTTPError("https://api.fastly.com/x", 503, "Service Unavailable", {}, io.BytesIO(b"err"))
            with mock.patch.object(migrate_kv_to_sql.urllib.request, "urlopen", side_effect=err):
                with self.assertRaises(urllib.error.HTTPError):
                    fetch_fastly_kv_entries("store123", "tok", prefix="quarantine:v1:", fail_on_error=True)

    def test_transform_rejects_bad_hash(self) -> None:
        self.assertIsNone(transform_kv_blob("blob:notahash", {"status": "active"}))

    def test_quarantine_hold_extraction_and_migration(self) -> None:
        holds = extract_active_quarantine_holds(
            f"quarantine:v1:{H1}",
            {
                "version": 1,
                "holds": {
                    "review:active": {"version": 1, "active": True},
                    "review:cleared": {"version": 1, "active": False},
                },
            },
        )
        self.assertEqual(holds, [(H1, "review:active")])
        with self.assertRaises(ValueError):
            extract_active_quarantine_holds(f"quarantine:v1:{H1}", {"version": 2, "holds": {}})
        with self.assertRaises(ValueError):
            extract_active_quarantine_holds(f"quarantine:v1:{H1}", {"version": 1, "holds": {"h": {"active": "yes"}}})
        with self.assertRaises(ValueError):
            extract_active_quarantine_holds(
                f"quarantine:v1:{H1}",
                {"version": 1, "holds": {"review": {"active": False}}},
            )
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "blossom.db"
            backup_path = Path(tmp) / "backup.json"
            backup_path.write_text(json.dumps({
                f"blob:{H2}": {"sha256": H2, "size": 1, "type": "video/mp4", "uploaded": 1, "owner": OWNER, "status": "active"},
                f"quarantine:v1:{H1}": {
                    "version": 1,
                    "holds": {
                        "review:active": {"version": 1, "active": True},
                        "review:released": {"version": 4, "active": False},
                    },
                },
            }))
            rc = migrate_kv_to_sql.main([
                "--from-backup", str(backup_path),
                "--quarantine-only",
                "--sqlite-path", str(db_path),
            ])
            self.assertEqual(rc, 0)
            conn = sqlite3.connect(str(db_path))
            try:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM blobs").fetchone()[0], 0)
                rows = conn.execute(
                    "SELECT hash, hold_id, version, active FROM quarantine_holds ORDER BY hold_id ASC"
                ).fetchall()
                self.assertEqual(
                    rows,
                    [
                        (H1, "review:active", 1, 1),
                        (H1, "review:released", 4, 0),
                    ],
                )
            finally:
                conn.close()

            # Re-importing a newer version updates the row (both re-hold and release),
            # while an older version does not downgrade SQL.
            backup_path.write_text(json.dumps({
                f"quarantine:v1:{H1}": {
                    "version": 1,
                    "holds": {
                        "review:active": {"version": 2, "active": False},
                        "review:released": {"version": 5, "active": True},
                    },
                },
            }))
            self.assertEqual(
                migrate_kv_to_sql.main([
                    "--from-backup", str(backup_path),
                    "--quarantine-only",
                    "--sqlite-path", str(db_path),
                ]),
                0,
            )
            conn = sqlite3.connect(str(db_path))
            try:
                rows = conn.execute(
                    "SELECT hash, hold_id, version, active FROM quarantine_holds ORDER BY hold_id ASC"
                ).fetchall()
                self.assertEqual(
                    rows,
                    [
                        (H1, "review:active", 2, 0),
                        (H1, "review:released", 5, 1),
                    ],
                )
            finally:
                conn.close()

            # Same-version conflict fails closed and rolls back.
            backup_path.write_text(json.dumps({
                f"quarantine:v1:{H1}": {
                    "version": 1,
                    "holds": {"review:released": {"version": 5, "active": False}},
                },
            }))
            with self.assertRaisesRegex(RuntimeError, "conflicts with source"):
                migrate_kv_to_sql.main([
                    "--from-backup", str(backup_path),
                    "--quarantine-only",
                    "--sqlite-path", str(db_path),
                ])

            # Duplicate normalized quarantine keys in backup fail closed.
            dup_backup = Path(tmp) / "dup_quarantine.json"
            dup_backup.write_text(json.dumps({
                f"quarantine:v1:{H1}": {"version": 1, "holds": {"h1": {"version": 1, "active": True}}},
                f"quarantine:v1:{H1.upper()}": {"version": 1, "holds": {"h2": {"version": 1, "active": True}}},
            }))
            with self.assertRaisesRegex(ValueError, "duplicate normalized quarantine"):
                migrate_kv_to_sql.read_kv_backup(dup_backup, quarantine_only=True)

            # Pre-versioned SQLite DB upgraded with upgrade_quarantine.sql gets CHECK constraints
            # and upgrades synthetic v1 holds on re-import.
            legacy_db = Path(tmp) / "legacy_quarantine.db"
            lconn = sqlite3.connect(str(legacy_db))
            try:
                lconn.execute(
                    "CREATE TABLE quarantine_holds (hash TEXT NOT NULL, hold_id TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (hash, hold_id))"
                )
                lconn.execute(
                    "INSERT INTO quarantine_holds(hash, hold_id, created_at) VALUES (?, ?, ?)",
                    (H1, "review:legacy", 100),
                )
                lconn.commit()
                lconn.executescript(
                    (Path(__file__).resolve().parent / "upgrade_quarantine.sql").read_text()
                )
                with self.assertRaises(sqlite3.IntegrityError):
                    lconn.execute(
                        "INSERT INTO quarantine_holds(hash, hold_id, version, active, created_at) VALUES (?, ?, 1, 2, 100)",
                        (H2, "bad:active"),
                    )
            finally:
                lconn.close()
            upgrade_backup = Path(tmp) / "upgrade_quarantine.json"
            upgrade_backup.write_text(json.dumps({
                f"quarantine:v1:{H1}": {
                    "version": 1,
                    "holds": {"review:legacy": {"version": 3, "active": False}},
                },
            }))
            self.assertEqual(
                migrate_kv_to_sql.main([
                    "--from-backup", str(upgrade_backup),
                    "--quarantine-only",
                    "--sqlite-path", str(legacy_db),
                ]),
                0,
            )
            lconn = sqlite3.connect(str(legacy_db))
            try:
                rows = lconn.execute(
                    "SELECT hash, hold_id, version, active FROM quarantine_holds"
                ).fetchall()
                self.assertEqual(rows, [(H1, "review:legacy", 3, 0)])
            finally:
                lconn.close()

            # Merged 128-hold capacity overflow fails closed.
            cap_db = Path(tmp) / "cap_quarantine.db"
            cap_backup1 = Path(tmp) / "cap1.json"
            cap_backup1.write_text(json.dumps({
                f"quarantine:v1:{H2}": {
                    "version": 1,
                    "holds": {f"h_{i:03d}": {"version": 1, "active": False} for i in range(128)},
                },
            }))
            self.assertEqual(
                migrate_kv_to_sql.main([
                    "--from-backup", str(cap_backup1),
                    "--quarantine-only",
                    "--sqlite-path", str(cap_db),
                ]),
                0,
            )
            cap_backup2 = Path(tmp) / "cap2.json"
            cap_backup2.write_text(json.dumps({
                f"quarantine:v1:{H2}": {
                    "version": 1,
                    "holds": {"h_overflow": {"version": 1, "active": True}},
                },
            }))
            with self.assertRaisesRegex(RuntimeError, "128 distinct hold IDs"):
                migrate_kv_to_sql.main([
                    "--from-backup", str(cap_backup2),
                    "--quarantine-only",
                    "--sqlite-path", str(cap_db),
                ])

            # Remote --sql-url drives real SQLite Hrana batches:
            # 1) Small hash + >17-hold hash flush at hash boundaries without splitting the large hash.
            # 2) Same-version conflict or 128-ID overflow on hold #25 rolls back holds #1..#24 atomically.
            # 3) Non-constraint step errors (schema/lock) are not misclassified as conflict/capacity.
            remote_db = sqlite3.connect(":memory:", isolation_level=None)
            try:
                remote_db.executescript(Path(__file__).with_name("schema.sql").read_text())
                batch_sizes: list[int] = []

                def remote_pipeline(req, timeout):
                    batch, close = json.loads(req.data)["requests"]
                    self.assertEqual((batch["type"], close["type"]), ("batch", "close"))
                    steps = batch["batch"]["steps"]
                    batch_sizes.append(len(steps) - 3)
                    results, errors = [], []
                    for step in steps:
                        cond = step.get("condition")
                        if cond:
                            check = cond.get("cond", cond)
                            self.assertEqual(check["type"], "ok")
                            ok = results[check["step"]] is not None
                            if ok == (cond["type"] == "not"):
                                results.append(None)
                                errors.append(None)
                                continue
                        stmt = step["stmt"]
                        args = [
                            int(arg["value"]) if arg.get("type") == "integer" else arg.get("value")
                            for arg in stmt.get("args", [])
                        ]
                        try:
                            rows = remote_db.execute(stmt["sql"], args).fetchall()
                            results.append({"rows": rows})
                            errors.append(None)
                        except sqlite3.Error as exc:
                            results.append(None)
                            errors.append({"message": str(exc)})
                    result = {"step_results": results, "step_errors": errors}
                    return io.BytesIO(json.dumps({"results": [
                        {"type": "ok", "response": {"type": "batch", "result": result}},
                        {"type": "ok", "response": {"type": "close"}},
                    ]}).encode())

                # Multi-hash flush: 1-hold H2 precedes 25-hold H1 -> 2 batches (3 stmts, then 75 stmts).
                h3 = "e" * 64
                many_holds = [(H2, "first_0", 1, True)] + [
                    (H1, f"h_{i:02d}", 1, i % 2 == 0) for i in range(25)
                ]
                with mock.patch("urllib.request.urlopen", side_effect=remote_pipeline):
                    migrate_entries(
                        [],
                        quarantine_holds=many_holds,
                        sql_url="https://remote.invalid",
                        sql_token="tok",
                    )
                self.assertEqual(batch_sizes, [3, 25 * 3])
                self.assertEqual(
                    remote_db.execute(
                        "SELECT COUNT(*) FROM quarantine_holds WHERE hash = ?", (H1,)
                    ).fetchone()[0],
                    25,
                )

                # Conflict on hold #25 for h3 rolls back holds #1..#24 atomically.
                remote_db.execute(
                    "INSERT INTO quarantine_holds(hash, hold_id, version, active, created_at) VALUES (?, ?, 2, 1, 100)",
                    (h3, "h_24"),
                )
                conflict_holds = [(h3, f"h_{i:02d}", 1, True) for i in range(24)] + [
                    (h3, "h_24", 2, False)
                ]
                with mock.patch("urllib.request.urlopen", side_effect=remote_pipeline), \
                        self.assertRaisesRegex(RuntimeError, re.escape(migrate_kv_to_sql.QUARANTINE_CONFLICT_ERROR)):
                    migrate_entries(
                        [],
                        quarantine_holds=conflict_holds,
                        sql_url="https://remote.invalid",
                        sql_token="tok",
                    )
                # Only the pre-existing row survives; holds h_00..h_23 rolled back completely.
                self.assertEqual(
                    remote_db.execute(
                        "SELECT hold_id, version, active FROM quarantine_holds WHERE hash = ?", (h3,)
                    ).fetchall(),
                    [("h_24", 2, 1)],
                )

                # Capacity overflow on hold #25 for H4 (104 pre-existing + 25 new = 129) rolls back all 25.
                h4 = "f" * 64
                for i in range(104):
                    remote_db.execute(
                        "INSERT INTO quarantine_holds(hash, hold_id, version, active, created_at) VALUES (?, ?, 1, 0, 100)",
                        (h4, f"pre_{i:03d}"),
                    )
                overflow_holds = [(h4, f"new_{i:02d}", 1, True) for i in range(25)]
                with mock.patch("urllib.request.urlopen", side_effect=remote_pipeline), \
                        self.assertRaisesRegex(RuntimeError, re.escape(migrate_kv_to_sql.QUARANTINE_CAPACITY_ERROR)):
                    migrate_entries(
                        [],
                        quarantine_holds=overflow_holds,
                        sql_url="https://remote.invalid",
                        sql_token="tok",
                    )
                self.assertEqual(
                    remote_db.execute(
                        "SELECT COUNT(*) FROM quarantine_holds WHERE hash = ?", (h4,)
                    ).fetchone()[0],
                    104,
                )
            finally:
                remote_db.close()

            # Non-constraint step errors (missing column, database locked) must NOT be misclassified
            # as quarantine version conflicts or capacity overflows.
            stmts = migrate_kv_to_sql.build_quarantine_upsert_statements(H1, "rev:1", 2, False, 100)
            for fail_idx, raw_err in (
                (1, {"code": "SQLITE_ERROR", "message": "no such column: version"}),
                (2, {"code": "SQLITE_BUSY", "message": "database is locked"}),
            ):
                step_errors: list[object] = [None] * (len(stmts) + 3)
                step_errors[fail_idx] = raw_err
                fake_body = json.dumps({
                    "results": [
                        {
                            "type": "ok",
                            "response": {
                                "result": {
                                    "step_results": [None] * (len(stmts) + 3),
                                    "step_errors": step_errors,
                                }
                            },
                        },
                        {"type": "ok", "response": {}},
                    ]
                }).encode()
                with mock.patch.object(
                    migrate_kv_to_sql.urllib.request,
                    "urlopen",
                    return_value=io.BytesIO(fake_body),
                ), self.assertRaisesRegex(RuntimeError, "libSQL import batch failed"):
                    migrate_kv_to_sql.execute_libsql_batch("https://remote.invalid", "tok", stmts)

    def test_derived_audio_mappings_block_backup_and_live_sql_import(self) -> None:
        audio = "d" * 64
        other_owner = "e" * 64
        shared_backup = {
            f"blob:{H1}": {"sha256": H1, "size": 10, "type": "video/mp4", "uploaded": 1, "owner": OWNER, "status": "active"},
            f"blob:{H2}": {"sha256": H2, "size": 10, "type": "video/mp4", "uploaded": 2, "owner": other_owner, "status": "active"},
            f"blob:{audio}": {"sha256": audio, "size": 5, "type": "audio/aac", "uploaded": 3, "owner": OWNER, "status": "active"},
            f"audio_refs:{audio}": [H1, H2],
        }
        unshared_backup = {
            f"blob:{H1}": {"sha256": H1, "size": 10, "type": "video/mp4", "uploaded": 1, "owner": OWNER, "status": "active"},
            f"blob:{audio}": {"sha256": audio, "size": 5, "type": "audio/aac", "uploaded": 3, "owner": OWNER, "status": "active"},
            f"audio_map:{H1}": {"audio_sha256": audio},
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, payload in (("shared", shared_backup), ("unshared", unshared_backup)):
                with self.subTest(case=name):
                    backup_path = Path(tmp) / f"{name}.json"
                    db_path = Path(tmp) / f"{name}.db"
                    backup_path.write_text(json.dumps(payload))
                    with self.assertRaisesRegex(ValueError, "derived-audio"):
                        migrate_kv_to_sql.main([
                            "--from-backup", str(backup_path),
                            "--sqlite-path", str(db_path),
                        ])
                    self.assertFalse(db_path.exists())

            # Direct entry imports also fail closed.
            with self.assertRaisesRegex(ValueError, "derived-audio"):
                migrate_entries([(f"audio_refs:{audio}", [H1, H2])], dry_run=True)
            with self.assertRaisesRegex(ValueError, "derived-audio"):
                migrate_entries([(f"audio_map:{H1}", {"audio_sha256": audio})], dry_run=True)

            # Quarantine-only import remains allowed when holds must be mirrored.
            q_backup = Path(tmp) / "quarantine.json"
            q_db = Path(tmp) / "quarantine.db"
            q_backup.write_text(json.dumps({
                **shared_backup,
                f"quarantine:v1:{audio}": {"version": 1, "holds": {"legal:1": {"version": 1, "active": True}}},
            }))
            self.assertEqual(
                migrate_kv_to_sql.main([
                    "--from-backup", str(q_backup),
                    "--quarantine-only",
                    "--sqlite-path", str(q_db),
                ]),
                0,
            )

        # Live --kv-store-id import fails closed on either derived-audio prefix.
        for derived_key in (f"audio_refs:{audio}", f"audio_map:{H1}"):
            with self.subTest(live_key=derived_key):
                pages = [
                    io.BytesIO(b'{"data":[]}'),
                    io.BytesIO(json.dumps({"data": [derived_key]}).encode()),
                ]
                with mock.patch.dict("os.environ", {"FASTLY_API_TOKEN": "synthetic"}), mock.patch.object(
                    migrate_kv_to_sql.urllib.request, "urlopen", side_effect=pages
                ), self.assertRaisesRegex(ValueError, "derived-audio"):
                    migrate_kv_to_sql.main(["--kv-store-id", "store", "--dry-run"])

    def test_orphan_refs_without_blob_or_tombstone_fail_closed_while_empty_refs_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Absent blob:<hash> with nonempty refs:<hash> must fail closed.
            absent_path = Path(tmp) / "absent.json"
            absent_db = Path(tmp) / "absent.db"
            absent_path.write_text(json.dumps({f"list:{OWNER}": [H1], f"refs:{H1}": [OWNER]}))
            with self.assertRaisesRegex(ValueError, "owner references lack blob metadata"):
                migrate_kv_to_sql.main(["--from-backup", str(absent_path), "--sqlite-path", str(absent_db)])
            self.assertFalse(absent_db.exists())

            # 2. Null blob:<hash> fence with nonempty refs:<hash> and no tombstone must fail closed.
            null_path = Path(tmp) / "null.json"
            null_db = Path(tmp) / "null.db"
            null_path.write_text(json.dumps({f"list:{OWNER}": [H1], f"blob:{H1}": None, f"refs:{H1}": [OWNER]}))
            with self.assertRaisesRegex(ValueError, "owner references lack blob metadata"):
                migrate_kv_to_sql.main(["--from-backup", str(null_path), "--sqlite-path", str(null_db)])
            self.assertFalse(null_db.exists())

            # 3. Genuinely empty refs:<hash> with absent or null blob:<hash> passes cleanly.
            empty_path = Path(tmp) / "empty.json"
            empty_db = Path(tmp) / "empty.db"
            empty_path.write_text(json.dumps({f"blob:{H1}": None, f"refs:{H1}": [], f"refs:{H2}": []}))
            rc = migrate_kv_to_sql.main(["--from-backup", str(empty_path), "--sqlite-path", str(empty_db)])
            self.assertEqual(rc, 0)

    def test_bounded_live_scan_verifies_unmatched_refs_against_later_pages_and_rejects_true_orphans(self) -> None:
        # Store has two valid blobs (H1, H2) and refs:H2 pointing to the second blob,
        # which falls outside --page-size 1 --max-pages 1 --allow-truncated.
        def make_urlopen(store: dict[str, Any]):
            def fake_urlopen(req, timeout=15):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                parsed = migrate_kv_to_sql.urllib.parse.urlparse(url)
                qs = migrate_kv_to_sql.urllib.parse.parse_qs(parsed.query)
                if parsed.path.endswith("/keys"):
                    prefix = qs.get("prefix", [""])[0]
                    limit = int(qs.get("limit", ["100"])[0])
                    cursor = qs.get("cursor", [None])[0]
                    keys = sorted(k for k in store if k.startswith(prefix))
                    start = int(cursor) if cursor is not None else 0
                    page = keys[start : start + limit]
                    meta = {"next_cursor": str(start + limit)} if start + limit < len(keys) else {}
                    return io.BytesIO(json.dumps({"data": page, "meta": meta}).encode())
                key = migrate_kv_to_sql.urllib.parse.unquote(parsed.path.split("/keys/", 1)[1])
                if key not in store:
                    raise migrate_kv_to_sql.urllib.error.HTTPError(url, 404, "Not Found", {}, None)
                return io.BytesIO(json.dumps(store[key]).encode())
            return fake_urlopen

        valid_store = {
            f"blob:{H1}": {"sha256": H1, "size": 10, "type": "video/mp4", "uploaded": 100, "owner": OWNER, "status": "active"},
            f"blob:{H2}": {"sha256": H2, "size": 20, "type": "video/mp4", "uploaded": 101, "owner": OWNER, "status": "active"},
            f"refs:{H2}": [OWNER],
        }
        with mock.patch.dict("os.environ", {"FASTLY_API_TOKEN": "synthetic"}), mock.patch.object(
            migrate_kv_to_sql.urllib.request, "urlopen", side_effect=make_urlopen(valid_store)
        ):
            rc = migrate_kv_to_sql.main([
                "--kv-store-id", "store",
                "--page-size", "1",
                "--max-pages", "1",
                "--allow-truncated",
                "--dry-run",
            ])
            self.assertEqual(rc, 0)

        # A genuinely missing or JSON-null blob with nonempty refs still fails closed on bounded scans.
        for label, bad_store in (
            ("missing", {f"blob:{H1}": valid_store[f"blob:{H1}"], f"refs:{H2}": [OWNER]}),
            ("null", {f"blob:{H1}": valid_store[f"blob:{H1}"], f"blob:{H2}": None, f"refs:{H2}": [OWNER]}),
        ):
            with self.subTest(orphan=label), mock.patch.dict(
                "os.environ", {"FASTLY_API_TOKEN": "synthetic"}
            ), mock.patch.object(
                migrate_kv_to_sql.urllib.request, "urlopen", side_effect=make_urlopen(bad_store)
            ), self.assertRaisesRegex(ValueError, "owner references lack blob metadata"):
                migrate_kv_to_sql.main([
                    "--kv-store-id", "store",
                    "--page-size", "1",
                    "--max-pages", "1",
                    "--allow-truncated",
                    "--dry-run",
                ])

        # Write mode MUST reject --allow-truncated for both SQLite and remote SQL targets so
        # independently paginated refs:/tombstone:/quarantine: listings cannot omit co-owners.
        coowner = "d" * 64
        shared_store = {
            f"blob:{H1}": {"sha256": H1, "size": 10, "type": "video/mp4", "uploaded": 100, "owner": OWNER, "status": "active"},
            f"blob:{H2}": {"sha256": H2, "size": 20, "type": "video/mp4", "uploaded": 101, "owner": OWNER, "status": "active"},
            f"refs:{'0' * 64}": [],
            f"refs:{H1}": [OWNER, coowner],
        }
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "shared.db"
            for target_args in (
                ["--sqlite-path", str(db_path)],
                ["--sql-url", "https://db.example.invalid"],
            ):
                with self.subTest(write_target=target_args[0]), mock.patch.dict(
                    "os.environ", {"FASTLY_API_TOKEN": "synthetic"}
                ), mock.patch.object(
                    migrate_kv_to_sql.urllib.request, "urlopen", side_effect=make_urlopen(shared_store)
                ), self.assertRaisesRegex(ValueError, "--allow-truncated is only supported with --dry-run"):
                    migrate_kv_to_sql.main([
                        "--kv-store-id", "store",
                        "--page-size", "1",
                        "--max-pages", "1",
                        "--allow-truncated",
                        *target_args,
                    ])
            self.assertFalse(db_path.exists())

            # Full import writes both owners for H1, and a second import still preserves runtime unlinks.
            with mock.patch.dict("os.environ", {"FASTLY_API_TOKEN": "synthetic"}), mock.patch.object(
                migrate_kv_to_sql.urllib.request, "urlopen", side_effect=make_urlopen(shared_store)
            ):
                rc = migrate_kv_to_sql.main([
                    "--kv-store-id", "store",
                    "--page-size", "1",
                    "--sqlite-path", str(db_path),
                ])
                self.assertEqual(rc, 0)
            conn = sqlite3.connect(str(db_path))
            try:
                owners_idx = sorted(
                    r[0] for r in conn.execute("SELECT owner FROM blob_owners WHERE hash = ?", (H1,))
                )
                body_owners = sorted(
                    json.loads(conn.execute("SELECT body FROM blobs WHERE hash = ?", (H1,)).fetchone()[0])["owners"]
                )
                self.assertEqual(owners_idx, sorted([OWNER, coowner]))
                self.assertEqual(body_owners, sorted([OWNER, coowner]))

                # Simulate a runtime unlink of OWNER and confirm re-running full import does not re-attach OWNER.
                conn.execute("DELETE FROM blob_owners WHERE hash = ? AND owner = ?", (H1, OWNER))
                conn.execute(
                    "UPDATE blobs SET revision = 2, owner = ?, body = json_set(body, '$.owners', json(?)) WHERE hash = ?",
                    (coowner, json.dumps([coowner]), H1),
                )
                conn.commit()
            finally:
                conn.close()

            with mock.patch.dict("os.environ", {"FASTLY_API_TOKEN": "synthetic"}), mock.patch.object(
                migrate_kv_to_sql.urllib.request, "urlopen", side_effect=make_urlopen(shared_store)
            ):
                rc = migrate_kv_to_sql.main([
                    "--kv-store-id", "store",
                    "--page-size", "1",
                    "--sqlite-path", str(db_path),
                ])
                self.assertEqual(rc, 0)
            conn = sqlite3.connect(str(db_path))
            try:
                owners_after = [
                    r[0] for r in conn.execute("SELECT owner FROM blob_owners WHERE hash = ?", (H1,))
                ]
                self.assertEqual(owners_after, [coowner])
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
