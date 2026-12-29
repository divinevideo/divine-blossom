#!/usr/bin/env python3
"""Unit tests for migrate_kv_to_b2.py (Fastly KV -> Backblaze B2 KV bucket)."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
from unittest.mock import patch
import unittest
import urllib.parse

from migrate_kv_to_b2 import (
    B2S3Client,
    build_b2_object_for_quarantine,
    build_b2_objects_for_record,
    main,
    migrate_to_b2,
    rev_timestamp,
    stream_fastly_blobs_to_b2,
)


def _fastly_list_router(
    blob_keys: list[str],
    audio_keys: list[str] | None = None,
    refs_keys: list[str] | None = None,
):
    def fake_urlopen(req, timeout=20):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(req.full_url).query)
        prefix = qs.get("prefix", [""])[0]
        if prefix == "audio_":
            return io.BytesIO(json.dumps({"data": list(audio_keys or [])}).encode())
        if prefix == "refs":
            return io.BytesIO(json.dumps({"data": list(refs_keys or [])}).encode())
        return io.BytesIO(json.dumps({"data": list(blob_keys)}).encode())

    return fake_urlopen


class FakeB2Store:
    def __init__(self, bucket: str) -> None:
        self.bucket = bucket
        self.objects: dict[str, bytes] = {}

    def opener(self, req, _timeout: float) -> tuple[int, bytes]:
        parsed = urllib.parse.urlparse(req.full_url)
        prefix = f"/{self.bucket}/"
        if not parsed.path.startswith(prefix):
            return 404, b"not found"
        key = "/".join(urllib.parse.unquote(seg) for seg in parsed.path[len(prefix) :].split("/"))
        method = req.get_method().upper()
        if method == "PUT":
            self.objects[key] = req.data or b""
            return 200, b""
        if method == "GET":
            if key not in self.objects:
                return 404, b"NoSuchKey"
            return 200, self.objects[key]
        return 405, b"method not allowed"


class MigrateKvToB2Test(unittest.TestCase):
    def test_rev_timestamp_orders_newest_first(self) -> None:
        self.assertLess(rev_timestamp(1800000010), rev_timestamp(1800000000))
        self.assertEqual(len(rev_timestamp(1800000000)), 10)

    def test_migrate_blobs_owners_and_quarantine_holds_with_readback_verify(self) -> None:
        h1 = "a" * 64
        h2 = "b" * 64
        owner = "c" * 64
        store = FakeB2Store("divine-blossom-kv")
        b2 = B2S3Client(
            region="us-east-005",
            bucket="divine-blossom-kv",
            key_id="synthetic-id",
            app_key="synthetic-key",
            prefix="staging/",
            opener=store.opener,
        )

        entries = [
            (
                f"blob:{h1}",
                {
                    "sha256": h1,
                    "size": 2048,
                    "type": "video/mp4",
                    "uploaded": 1800000000,
                    "owner": owner,
                    "status": "active",
                },
            ),
            (
                f"blob:{h2}",
                {
                    "sha256": h2,
                    "size": 1024,
                    "type": "video/mp4",
                    "uploaded": 1800000010,
                    "owner": owner,
                    "status": "deleted",
                },
            ),
            (
                f"quarantine:v1:{h1}",
                {"version": 1, "holds": {"legal:hold-1": {"version": 1, "active": True}}},
            ),
        ]

        summary = migrate_to_b2(
            entries,
            b2=b2,
            workers=4,
            dry_run=False,
            verify_sample=5,
            now_ts=1800000500,
        )
        self.assertEqual(summary["blobs"], 2)
        self.assertTrue(store.objects[f"staging/owner_generation/{owner}"])
        self.assertEqual(summary["quarantine_holds"], 1)
        self.assertIn(f"staging/blob/{h1}.json", store.objects)
        self.assertIn(f"staging/owners/{owner}/{rev_timestamp(1800000000)}_{h1}", store.objects)
        # Hidden records remain discoverable for account erasure.
        self.assertIn(f"staging/owners/{owner}/{rev_timestamp(1800000010)}_{h2}", store.objects)
        # Quarantine hold key is URL-encoded and verified
        enc_hold = urllib.parse.quote("legal:hold-1", safe="")
        qkey = f"staging/quarantine/{h1}/{enc_hold}"
        self.assertIn(qkey, store.objects)
        self.assertEqual(json.loads(store.objects[qkey])["hold_id"], "legal:hold-1")

    def import_backup(self, backup, *options):
        store = FakeB2Store("synthetic-bucket")
        client = B2S3Client(region="us-east-005", bucket=store.bucket,
                            key_id="synthetic", app_key="synthetic", opener=store.opener)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "backup.json"
            path.write_text(json.dumps(backup))
            with patch("migrate_kv_to_b2.load_b2_config", return_value={
                "region": "us-east-005", "bucket": store.bucket, "key_id": "synthetic", "app_key": "synthetic"
            }), patch("migrate_kv_to_b2.B2S3Client", return_value=client), patch("sys.stdout", new_callable=io.StringIO):
                self.assertEqual(main(["--from-backup", str(path), *options]), 0)
        return store.objects

    def test_backup_preserves_shared_owners_tombstones_and_active_holds(self):
        h, orphan, primary, other = (c * 64 for c in "abcd")
        data = {
            f"blob:{h}": {"owner": primary, "uploaded": 123, "status": "active"},
            f"refs:{h}": [primary, other.upper()],
            "blob:" + "e" * 64: None,
            f"tombstone:{h}": {},
            f"tombstone:{orphan}": "deleted",
            f"refs:{orphan}": [other],
            f"quarantine:v1:{h}": {"version": 1, "holds": {
                "review": {"version": 1, "active": True},
                "released": {"version": 2, "active": False},
            }},
        }
        for backup in (data, {"data": data, "count": len(data)}):
            with self.subTest(wrapped="data" in backup):
                objects = self.import_backup(backup)
                self.assertNotIn("blob/" + "e" * 64 + ".json", objects)
                row = json.loads(objects[f"blob/{h}.json"])
                self.assertEqual(row["owners"], [primary, other])
                self.assertTrue(row["held"])
                self.assertEqual(row["status"], "deleted")
                for owner in (primary, other):
                    self.assertIn(f"owners/{owner}/{rev_timestamp(123)}_{h}", objects)
                orphan_row = json.loads(objects[f"blob/{orphan}.json"])
                self.assertTrue(orphan_row["held"])
                self.assertEqual(orphan_row["owners"], [other])
                hold = f"quarantine/{h}/review"
                self.assertIn(hold, objects)
                self.assertNotIn(f"quarantine/{h}/released", objects)
                self.assertEqual(list(self.import_backup(backup, "--quarantine-only")), [hold])

    def test_backup_rejects_unsupported_skip_existing_before_writing(self):
        with patch("sys.stderr", new_callable=io.StringIO) as stderr, self.assertRaises(SystemExit):
            self.import_backup({"blob:" + "a" * 64: {"status": "active"}}, "--skip-existing")
        self.assertIn("--skip-existing", stderr.getvalue())

    def test_incomplete_or_malformed_backups_are_rejected(self):
        h = "a" * 64
        for bad in ({"data": {}, "count": 1}, {f"refs:{h}": {}}, {f"quarantine:v1:{h}": []}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.import_backup(bad)

    def test_tombstone_overrides_unrecognized_blob_status_and_preserves_owners(self) -> None:
        h_stale, h_only, primary, other = (c * 64 for c in "12ab")
        backup = {
            f"blob:{h_stale}": {"owner": primary, "uploaded": 456, "status": "legacy_unknown"},
            f"refs:{h_stale}": [other],
            f"tombstone:{h_stale}": {"deleted_at": 500},
        }
        objects = self.import_backup(backup)
        row = json.loads(objects[f"blob/{h_stale}.json"])
        self.assertEqual(row["status"], "deleted")
        self.assertTrue(row["held"])
        self.assertEqual(row["owners"], [primary, other])
        for owner in (primary, other):
            self.assertIn(f"owners/{owner}/{rev_timestamp(456)}_{h_stale}", objects)

        # Authoritative tombstone also overrides a missing status while non-tombstoned
        # blobs with missing/blank status are rejected.
        h_missing = "3" * 64
        for bad_meta in (
            {"owner": primary, "uploaded": 456},
            {"owner": primary, "uploaded": 456, "status": None},
            {"owner": primary, "uploaded": 456, "status": "   "},
        ):
            with self.subTest(meta=bad_meta), self.assertRaisesRegex(
                ValueError, "missing blob status"
            ):
                self.import_backup({f"blob:{h_missing}": bad_meta})
        tomb_objects = self.import_backup(
            {
                f"blob:{h_missing}": {"owner": primary, "uploaded": 456},
                f"refs:{h_missing}": [other],
                f"tombstone:{h_missing}": {"deleted_at": 500},
            }
        )
        tomb_row = json.loads(tomb_objects[f"blob/{h_missing}.json"])
        self.assertEqual(tomb_row["status"], "deleted")
        self.assertTrue(tomb_row["held"])
        self.assertEqual(tomb_row["owners"], [primary, other])

        # Direct migrate_to_b2 also preserves tombstone-only hashes and their refs owners.
        store = FakeB2Store("synthetic-bucket")
        client = B2S3Client(
            region="us-east-005",
            bucket=store.bucket,
            key_id="synthetic",
            app_key="synthetic",
            opener=store.opener,
        )
        summary = migrate_to_b2([], b2=client, tombstones={h_only}, refs_by_hash={h_only: [other]})
        self.assertEqual(summary["blobs"], 1)
        only_row = json.loads(store.objects[f"blob/{h_only}.json"])
        self.assertEqual(only_row["status"], "deleted")
        self.assertTrue(only_row["held"])
        self.assertEqual(only_row["owners"], [other])
        self.assertIn(f"owners/{other}/{rev_timestamp(0)}_{h_only}", store.objects)

    def test_embedded_owner_survives_ordinary_and_tombstoned_b2_imports(self):
        h1, h2, primary, shared, ref = (c * 64 for c in "12abc")
        raw = {"owner": primary, "owners": [primary, shared.upper()], "uploaded": 42, "status": "active"}
        objects = self.import_backup({
            f"blob:{h1}": raw, f"blob:{h2}": raw, f"tombstone:{h2}": {}, f"refs:{h2}": [ref],
        })
        for h, owners in ((h1, [primary, shared]), (h2, [primary, shared, ref])):
            row = json.loads(objects[f"blob/{h}.json"])
            self.assertEqual(row["owners"], owners)
            self.assertEqual(row["held"], h == h2)
            self.assertIn(f"owners/{shared}/{rev_timestamp(42)}_{h}", objects)

    def test_live_tombstones_survive_missing_blobs_and_resumed_scans(self):
        orphan, fence, stale, ordinary, primary, shared = (c * 64 for c in "1234ab")
        source = {
            f"refs:{orphan}": [shared.upper()],
            f"blob:{fence}": None,
            f"refs:{fence}": [primary],
            f"blob:{stale}": {"owner": primary, "status": "obsolete", "uploaded": 45},
            f"refs:{stale}": [shared],
            f"blob:{ordinary}": {"owner": primary, "status": "active"},
        }
        for resume in (False, True):
            with self.subTest(resume=resume), tempfile.TemporaryDirectory() as folder:
                cursor = Path(folder) / "cursor"
                if resume:
                    cursor.write_text("next-page")
                keys = [f"blob:{ordinary}"]
                if not resume:
                    keys.extend([f"blob:{stale}", f"blob:{fence}"])
                store = FakeB2Store("synthetic-bucket")
                client = B2S3Client(region="us-east-005", bucket=store.bucket,
                                    key_id="synthetic", app_key="synthetic", opener=store.opener)
                with patch("urllib.request.urlopen", side_effect=_fastly_list_router(keys)), patch(
                    "migrate_kv_to_b2.fetch_fastly_key", side_effect=lambda _, __, key: source.get(key)
                ):
                    summary = stream_fastly_blobs_to_b2(
                        "store", "synthetic", client, tombstones={orphan, fence, stale},
                        cursor_file=cursor, page_size=2, verify_sample=10,
                    )
                self.assertEqual(summary["blobs"], 4)
                self.assertEqual(summary["verified"], 4)
                self.assertEqual(summary["skipped"], 0)
                self.assertFalse(json.loads(store.objects[f"blob/{ordinary}.json"])["held"])
                for h, owners, timestamp in ((orphan, [shared], 0), (fence, [primary], 0),
                                             (stale, [primary, shared], 45)):
                    row = json.loads(store.objects[f"blob/{h}.json"])
                    self.assertTrue(row["held"])
                    self.assertEqual(row["status"], "deleted")
                    self.assertEqual(row["owners"], owners)
                    for owner in owners:
                        self.assertIn(f"owners/{owner}/{rev_timestamp(timestamp)}_{h}", store.objects)
                        self.assertTrue(store.objects[f"owner_generation/{owner}"])

    def test_live_resume_repairs_ordinary_owner_after_failed_index_write(self):
        h, owner = "a" * 64, "b" * 64
        source = {f"blob:{h}": {"owner": owner, "status": "active", "uploaded": 45}}
        store = FakeB2Store("synthetic-bucket")
        index = f"owners/{owner}/{rev_timestamp(45)}_{h}"
        failed = False

        def fail_once(req, timeout):
            nonlocal failed
            if not failed and req.get_method() == "PUT" and req.full_url.endswith(index):
                failed = True
                return 500, b"synthetic failure"
            return store.opener(req, timeout)

        client = B2S3Client(region="us-east-005", bucket=store.bucket,
                            key_id="synthetic", app_key="synthetic", opener=fail_once)
        with patch("urllib.request.urlopen", side_effect=_fastly_list_router(list(source))), patch(
            "migrate_kv_to_b2.fetch_fastly_key", side_effect=lambda _, __, k: source.get(k)
        ):
            with self.assertRaisesRegex(RuntimeError, "synthetic failure"):
                stream_fastly_blobs_to_b2("store", "synthetic", client)
            self.assertNotIn(index, store.objects)
            stream_fastly_blobs_to_b2("store", "synthetic", client, skip_existing=True)
        self.assertIn(index, store.objects)

    def test_live_rejects_mixed_case_refs_before_using_lowercase_point_lookups(self):
        pages = [io.BytesIO(json.dumps({"data": keys}).encode()) for keys in ([], ["refs:" + "A" * 64])]
        with patch.dict(os.environ, FASTLY_API_TOKEN="synthetic"), patch(
            "urllib.request.urlopen", side_effect=pages
        ), self.assertRaisesRegex(ValueError, "noncanonical"):
            main(["--kv-store-id", "store", "--dry-run"])

    def test_live_noncanonical_held_blob_cannot_silently_lose_owner(self):
        h, owner = "ab" * 32, "c" * 64
        key = f"blob:{h.upper()}"
        source = {key: {"owner": owner, "status": "deleted"}}
        with patch("urllib.request.urlopen", side_effect=_fastly_list_router([key])), patch(
            "migrate_kv_to_b2.fetch_fastly_key", side_effect=lambda _, __, k: source.get(k)
        ), self.assertRaisesRegex(ValueError, "noncanonical"):
            stream_fastly_blobs_to_b2("store", "synthetic", None, tombstones={h}, dry_run=True)

    def test_live_skip_existing_cannot_mask_conflicting_tombstone(self):
        h = "a" * 64
        store = FakeB2Store("synthetic-bucket")
        client = B2S3Client(region="us-east-005", bucket=store.bucket,
                            key_id="synthetic", app_key="synthetic", opener=store.opener)
        key = f"blob/{h}.json"
        store.objects[key] = b'{"status":"active"}'
        with patch("migrate_kv_to_b2.fetch_fastly_key", return_value=None), patch(
            "urllib.request.urlopen", side_effect=_fastly_list_router([])
        ), self.assertRaisesRegex(RuntimeError, "tombstone"):
            stream_fastly_blobs_to_b2("store", "synthetic", client, tombstones={h}, skip_existing=True)
        self.assertEqual(store.objects[key], b'{"status":"active"}')

    def test_owner_private_media_is_never_left_public(self):
        h, owner = "a" * 64, "b" * 64
        public = {"owner": owner, "status": "active", "uploaded": 1}
        private = {**public, "owner_private": True}
        key = f"blob/{h}.json"
        stored = json.loads(self.import_backup({f"blob:{h}": private})[key])
        self.assertEqual((stored["status"], stored["ownerPrivate"]), ("restricted", True))

        # A resumed scan must not accept the public row an earlier pass seeded.
        store = FakeB2Store("synthetic-bucket")
        client = B2S3Client(region="us-east-005", bucket=store.bucket,
                            key_id="synthetic", app_key="synthetic", opener=store.opener)
        migrate_to_b2([(f"blob:{h}", public)], b2=client)
        with patch(
            "migrate_kv_to_b2.fetch_fastly_key",
            side_effect=lambda _store, _token, k: private if k.startswith("blob:") else None,
        ), patch(
            "urllib.request.urlopen", side_effect=_fastly_list_router([f"blob:{h}"])
        ), self.assertRaisesRegex(RuntimeError, "conflicts with a Fastly blob"):
            stream_fastly_blobs_to_b2("store", "synthetic", client, skip_existing=True)

    def test_live_retry_repairs_tombstone_indexes_without_replacing_metadata(self):
        h, owner = "a" * 64, "b" * 64
        store = FakeB2Store("synthetic-bucket")
        client = B2S3Client(region="us-east-005", bucket=store.bucket,
                            key_id="synthetic", app_key="synthetic", opener=store.opener)
        key = f"blob/{h}.json"
        migrate_to_b2([], b2=client, tombstones={h}, refs_by_hash={h: [owner]})
        original = json.dumps(json.loads(store.objects[key]), indent=2).encode()
        store.objects = {key: original}
        with patch("migrate_kv_to_b2.fetch_fastly_key", side_effect=[None, [owner]]), patch(
            "urllib.request.urlopen", side_effect=_fastly_list_router([])
        ):
            summary = stream_fastly_blobs_to_b2(
                "store", "synthetic", client, tombstones={h}, skip_existing=True, verify_sample=1
            )
        self.assertEqual(summary["verified"], 1)
        self.assertEqual(store.objects[key], original)
        self.assertIn(f"owners/{owner}/{rev_timestamp(0)}_{h}", store.objects)

    def test_reject_incomplete_ownership_and_unrecognized_status_without_tombstone(self):
        h = "a" * 64
        with self.assertRaisesRegex(ValueError, "unrecognized blob status"):
            self.import_backup({f"blob:{h}": {"status": "obsolete"}})
        with patch("migrate_kv_to_b2.fetch_fastly_key", side_effect=[None, ["bad"]]), patch(
            "urllib.request.urlopen", side_effect=_fastly_list_router([])
        ), self.assertRaisesRegex(ValueError, "invalid ownership references"):
            stream_fastly_blobs_to_b2("store", "synthetic", None, tombstones={h}, dry_run=True)

    def test_build_objects_helpers_are_deterministic(self) -> None:
        h = "d" * 64
        qkey, qbody, ctype = build_b2_object_for_quarantine(h, "hold-9", 1700000000)
        self.assertEqual(qkey, f"quarantine/{h}/hold-9")
        self.assertEqual(ctype, "application/json")
        self.assertEqual(json.loads(qbody)["created_at"], 1700000000)

        objs = build_b2_objects_for_record(
            {
                "hash": h,
                "revision": 1,
                "size": 10,
                "type": "image/jpeg",
                "uploaded": 1700000000,
                "owners": ["e" * 64],
                "status": "active",
                "ageRestricted": False,
                "held": False,
                "gate": None,
                "cleanupPending": False,
            }
        )
        self.assertEqual(len(objs), 4)
        self.assertIn("owner_generation/" + "e" * 64, [key for key, _, _ in objs])

    def test_derived_audio_mappings_block_backup_and_live_b2_import(self) -> None:
        v1, v2, audio = "a" * 64, "b" * 64, "d" * 64
        owner1, owner2 = "c" * 64, "e" * 64
        shared = {
            f"blob:{v1}": {"sha256": v1, "size": 10, "type": "video/mp4", "uploaded": 1, "owner": owner1, "status": "active"},
            f"blob:{v2}": {"sha256": v2, "size": 10, "type": "video/mp4", "uploaded": 2, "owner": owner2, "status": "active"},
            f"blob:{audio}": {"sha256": audio, "size": 5, "type": "audio/aac", "uploaded": 3, "owner": owner1, "status": "active"},
            f"audio_refs:{audio}": [v1, v2],
        }
        unshared = {
            f"blob:{v1}": {"sha256": v1, "size": 10, "type": "video/mp4", "uploaded": 1, "owner": owner1, "status": "active"},
            f"blob:{audio}": {"sha256": audio, "size": 5, "type": "audio/aac", "uploaded": 3, "owner": owner1, "status": "active"},
            f"audio_map:{v1}": {"audio_sha256": audio},
        }
        for name, payload in (("shared", shared), ("unshared", unshared)):
            with self.subTest(backup=name), self.assertRaisesRegex(ValueError, "derived-audio"):
                self.import_backup(payload)

        with self.assertRaisesRegex(ValueError, "derived-audio"):
            migrate_to_b2([(f"audio_refs:{audio}", [v1, v2])], b2=None, dry_run=True)
        with self.assertRaisesRegex(ValueError, "derived-audio"):
            migrate_to_b2([(f"audio_map:{v1}", {"audio_sha256": audio})], b2=None, dry_run=True)

        for derived_key in (f"audio_refs:{audio}", f"audio_map:{v1}"):
            with self.subTest(live_key=derived_key):
                pages = [
                    io.BytesIO(json.dumps({"data": keys}).encode())
                    for keys in ([], [], [derived_key])
                ]
                with patch.dict(os.environ, FASTLY_API_TOKEN="synthetic"), patch(
                    "urllib.request.urlopen", side_effect=pages
                ), self.assertRaisesRegex(ValueError, "derived-audio"):
                    main(["--kv-store-id", "store", "--dry-run"])

        # Direct stream_fastly_blobs_to_b2 calls also fail closed before writing blobs or resumed tombstones.
        for derived_key in (f"audio_refs:{audio}", f"audio_map:{v1}"):
            for resume in (False, True):
                with self.subTest(direct_stream=derived_key, resume=resume), tempfile.TemporaryDirectory() as folder:
                    cursor = Path(folder) / "cursor"
                    if resume:
                        cursor.write_text("next-page")
                    store = FakeB2Store("synthetic-bucket")
                    client = B2S3Client(
                        region="us-east-005",
                        bucket=store.bucket,
                        key_id="synthetic",
                        app_key="synthetic",
                        opener=store.opener,
                    )
                    source = {
                        f"blob:{v1}": {"owner": owner1, "status": "active", "uploaded": 1},
                        f"refs:{v2}": [owner2],
                    }
                    with patch(
                        "urllib.request.urlopen",
                        side_effect=_fastly_list_router([f"blob:{v1}"], [derived_key]),
                    ), patch(
                        "migrate_kv_to_b2.fetch_fastly_key",
                        side_effect=lambda _, __, k: source.get(k),
                    ), self.assertRaisesRegex(ValueError, "derived-audio"):
                        stream_fastly_blobs_to_b2(
                            "store",
                            "synthetic",
                            client,
                            tombstones={v2},
                            cursor_file=cursor,
                        )
                    self.assertEqual(store.objects, {})

    def test_orphan_refs_without_blob_or_tombstone_fail_closed_while_empty_refs_pass(self) -> None:
        h1, h2 = "a" * 64, "b" * 64
        owner = "c" * 64
        # 1. Backup import: absent blob and null blob with nonempty refs fail closed.
        for name, payload in (
            ("absent_blob", {f"list:{owner}": [h1], f"refs:{h1}": [owner]}),
            ("null_blob", {f"list:{owner}": [h1], f"blob:{h1}": None, f"refs:{h1}": [owner]}),
        ):
            with self.subTest(backup=name), self.assertRaisesRegex(
                ValueError, "owner references lack blob metadata"
            ):
                self.import_backup(payload)

        # 2. Backup import: genuinely empty refs with absent or null blob passes cleanly.
        objs = self.import_backup({f"blob:{h1}": None, f"refs:{h1}": [], f"refs:{h2}": []})
        self.assertEqual(objs, {})

        # 3. Direct live B2 stream: absent or null blob with nonempty refs fails before any writes.
        for name, source in (
            ("live_absent", {f"refs:{h1}": [owner]}),
            ("live_null", {f"blob:{h1}": None, f"refs:{h1}": [owner]}),
        ):
            with self.subTest(live=name):
                store = FakeB2Store("synthetic-bucket")
                client = B2S3Client(
                    region="us-east-005",
                    bucket=store.bucket,
                    key_id="synthetic",
                    app_key="synthetic",
                    opener=store.opener,
                )
                with patch(
                    "urllib.request.urlopen",
                    side_effect=_fastly_list_router(
                        [f"blob:{h1}"] if f"blob:{h1}" in source else [],
                        refs_keys=[f"refs:{h1}"],
                    ),
                ), patch(
                    "migrate_kv_to_b2.fetch_fastly_key",
                    side_effect=lambda _, __, k: source.get(k),
                ), self.assertRaisesRegex(ValueError, "owner references lack blob metadata"):
                    stream_fastly_blobs_to_b2("store", "synthetic", client)
                self.assertEqual(store.objects, {})

        # 4. Direct live B2 stream: empty refs with missing/null blob passes cleanly.
        store = FakeB2Store("synthetic-bucket")
        client = B2S3Client(
            region="us-east-005",
            bucket=store.bucket,
            key_id="synthetic",
            app_key="synthetic",
            opener=store.opener,
        )
        with patch(
            "urllib.request.urlopen",
            side_effect=_fastly_list_router([f"blob:{h1}"], refs_keys=[f"refs:{h1}", f"refs:{h2}"]),
        ), patch(
            "migrate_kv_to_b2.fetch_fastly_key",
            side_effect=lambda _, __, k: [] if k.startswith("refs:") else None,
        ):
            out = stream_fastly_blobs_to_b2("store", "synthetic", client)
        self.assertEqual(out["blobs"], 0)
        self.assertEqual(store.objects, {})

    def test_live_b2_stream_rejects_non_object_blob_without_advancing_checkpoint(self) -> None:
        h = "e" * 64

        def fake_urlopen(req, timeout=20):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            parsed = urllib.parse.urlparse(url)
            qs = urllib.parse.parse_qs(parsed.query)
            prefix = qs.get("prefix", [""])[0]
            if prefix == "blob":
                cursor = qs.get("cursor", [None])[0]
                if cursor == "page-one":
                    payload = {"data": [f"blob:{h}"], "meta": {"next_cursor": "page-two"}}
                else:
                    payload = {"data": [], "meta": {}}
            else:
                payload = {"data": [], "meta": {}}
            return io.BytesIO(json.dumps(payload).encode("utf-8"))

        for bad in ([], "corrupt", 123, True):
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as tmp:
                cursor_file = Path(tmp) / "cursor.txt"
                cursor_file.write_text("page-one\n", encoding="utf-8")
                store = FakeB2Store("synthetic-bucket")
                client = B2S3Client(
                    region="us-east-005",
                    bucket=store.bucket,
                    key_id="synthetic",
                    app_key="synthetic",
                    opener=store.opener,
                )
                with patch("urllib.request.urlopen", side_effect=fake_urlopen), patch(
                    "migrate_kv_to_b2.fetch_fastly_key",
                    side_effect=lambda _, __, k: bad if k == f"blob:{h}" else None,
                ), self.assertRaisesRegex(ValueError, "cannot verify Fastly blob metadata"):
                    stream_fastly_blobs_to_b2(
                        "store", "synthetic", client, cursor_file=cursor_file
                    )
                self.assertEqual(store.objects, {})
                self.assertEqual(cursor_file.read_text(encoding="utf-8").strip(), "page-one")

        # Missing key / JSON null fence with no refs/existing/tombstone still skips and advances.
        with tempfile.TemporaryDirectory() as tmp:
            cursor_file = Path(tmp) / "cursor.txt"
            cursor_file.write_text("page-one\n", encoding="utf-8")
            store = FakeB2Store("synthetic-bucket")
            client = B2S3Client(
                region="us-east-005",
                bucket=store.bucket,
                key_id="synthetic",
                app_key="synthetic",
                opener=store.opener,
            )
            with patch("urllib.request.urlopen", side_effect=fake_urlopen), patch(
                "migrate_kv_to_b2.fetch_fastly_key",
                return_value=None,
            ):
                out = stream_fastly_blobs_to_b2(
                    "store",
                    "synthetic",
                    client,
                    cursor_file=cursor_file,
                    max_pages=1,
                    allow_truncated=True,
                )
            self.assertEqual(out["skipped"], 1)
            self.assertEqual(store.objects, {})
            self.assertEqual(cursor_file.read_text(encoding="utf-8").strip(), "page-two")

    def test_bounded_dry_run_does_not_advance_checkpoint_before_write_run(self) -> None:
        h1, h2, owner = "1" * 64, "2" * 64, "a" * 64
        source = {
            f"blob:{h1}": {"owner": owner, "uploaded": 100, "status": "active"},
            f"blob:{h2}": {"owner": owner, "uploaded": 200, "status": "active"},
        }

        def fake_urlopen(req, timeout=20):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            parsed = urllib.parse.urlparse(url)
            qs = urllib.parse.parse_qs(parsed.query)
            prefix = qs.get("prefix", [""])[0]
            if prefix == "blob":
                cursor = qs.get("cursor", [None])[0]
                if cursor is None:
                    payload = {"data": [f"blob:{h1}"], "meta": {"next_cursor": "page-two"}}
                elif cursor == "page-two":
                    payload = {"data": [f"blob:{h2}"], "meta": {}}
                else:
                    payload = {"data": [], "meta": {}}
            else:
                payload = {"data": [], "meta": {}}
            return io.BytesIO(json.dumps(payload).encode("utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            cursor_file = Path(tmp) / "cursor.txt"
            store = FakeB2Store("synthetic-bucket")
            client = B2S3Client(
                region="us-east-005",
                bucket=store.bucket,
                key_id="synthetic",
                app_key="synthetic",
                opener=store.opener,
            )
            with patch("urllib.request.urlopen", side_effect=fake_urlopen), patch(
                "migrate_kv_to_b2.fetch_fastly_key",
                side_effect=lambda _, __, k: source.get(k),
            ):
                preview = stream_fastly_blobs_to_b2(
                    "store",
                    "synthetic",
                    None,
                    cursor_file=cursor_file,
                    max_pages=1,
                    allow_truncated=True,
                    dry_run=True,
                )
                self.assertEqual(preview["pages"], 1)
                self.assertEqual(preview["objects_written"], 0)
                self.assertFalse(cursor_file.exists())
                self.assertEqual(store.objects, {})

                written = stream_fastly_blobs_to_b2(
                    "store",
                    "synthetic",
                    client,
                    cursor_file=cursor_file,
                )
                self.assertEqual(written["blobs"], 2)
                self.assertEqual(cursor_file.read_text(encoding="utf-8").strip(), "")

            for h, uploaded in ((h1, 100), (h2, 200)):
                self.assertIn(f"blob/{h}.json", store.objects)
                self.assertIn(f"owners/{owner}/{rev_timestamp(uploaded)}_{h}", store.objects)

    def test_failed_readback_verification_does_not_advance_write_checkpoint(self) -> None:
        h1, h2, h3, owner = "3" * 64, "4" * 64, "5" * 64, "b" * 64
        source = {
            f"blob:{h1}": {"owner": owner, "uploaded": 100, "status": "active"},
            f"blob:{h2}": {"owner": owner, "uploaded": 150, "status": "active"},
            f"blob:{h3}": {"owner": owner, "uploaded": 200, "status": "active"},
        }

        def fake_urlopen(req, timeout=20):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            parsed = urllib.parse.urlparse(url)
            qs = urllib.parse.parse_qs(parsed.query)
            prefix = qs.get("prefix", [""])[0]
            if prefix == "blob":
                cursor = qs.get("cursor", [None])[0]
                if cursor is None:
                    payload = {
                        "data": [f"blob:{h1}", f"blob:{h2}"],
                        "meta": {"next_cursor": "page-two"},
                    }
                elif cursor == "page-two":
                    payload = {"data": [f"blob:{h3}"], "meta": {}}
                else:
                    payload = {"data": [], "meta": {}}
            else:
                payload = {"data": [], "meta": {}}
            return io.BytesIO(json.dumps(payload).encode("utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            cursor_file = Path(tmp) / "cursor.txt"
            store = FakeB2Store("synthetic-bucket")
            client = B2S3Client(
                region="us-east-005",
                bucket=store.bucket,
                key_id="synthetic",
                app_key="synthetic",
                opener=store.opener,
            )
            orig_get = client.get_bytes
            fail_h1_readback = True

            def flaky_get(key: str) -> bytes | None:
                if fail_h1_readback and key == f"blob/{h1}.json":
                    store.objects.pop(key, None)
                    return None
                return orig_get(key)

            client.get_bytes = flaky_get  # type: ignore[method-assign]

            delay_key: str | None = None

            def ordered_fetch(_store_id: str, _token: str, key: str):
                if delay_key == key:
                    import time

                    time.sleep(0.05)
                return source.get(key)

            with patch("urllib.request.urlopen", side_effect=fake_urlopen), patch(
                "migrate_kv_to_b2.fetch_fastly_key",
                side_effect=ordered_fetch,
            ):
                # Attempt 1: h1 finishes before h2; h1 fails readback -> checkpoint stays absent.
                delay_key = f"blob:{h2}"
                with self.assertRaisesRegex(RuntimeError, "Verification failed"):
                    stream_fastly_blobs_to_b2(
                        "store",
                        "synthetic",
                        client,
                        cursor_file=cursor_file,
                        workers=2,
                        max_pages=1,
                        allow_truncated=True,
                        verify_sample=1,
                    )
                self.assertFalse(cursor_file.exists())

                # Attempt 2: reverse worker completion order (h2 finishes before h1) while
                # h1 still fails readback -> deterministic sample selection MUST still sample h1
                # and refuse to advance the checkpoint.
                delay_key = f"blob:{h1}"
                with self.assertRaisesRegex(RuntimeError, "Verification failed"):
                    stream_fastly_blobs_to_b2(
                        "store",
                        "synthetic",
                        client,
                        cursor_file=cursor_file,
                        workers=2,
                        max_pages=1,
                        allow_truncated=True,
                        verify_sample=1,
                    )
                self.assertFalse(cursor_file.exists())

                # Attempt 3: once h1 passes readback, retry completes both pages cleanly.
                delay_key = None
                fail_h1_readback = False
                resumed = stream_fastly_blobs_to_b2(
                    "store",
                    "synthetic",
                    client,
                    cursor_file=cursor_file,
                    workers=2,
                    verify_sample=3,
                )
                self.assertEqual(resumed["blobs"], 3)
                self.assertEqual(resumed["verified"], 3)
                self.assertEqual(cursor_file.read_text(encoding="utf-8").strip(), "")

            for h, uploaded in ((h1, 100), (h2, 150), (h3, 200)):
                self.assertIn(f"blob/{h}.json", store.objects)
                self.assertIn(f"owners/{owner}/{rev_timestamp(uploaded)}_{h}", store.objects)

    def test_malformed_primary_owner_rejected_with_co_owner_in_backup_and_live_b2(self) -> None:
        h, primary, co_owner = "6" * 64, "c" * 64, "d" * 64
        bad_records: list[dict[str, object]] = [
            {"owner": [primary], "status": "active", "uploaded": 100},
            {"owner": "not-a-pubkey", "status": "active", "uploaded": 100},
            {"owner": 123, "status": "active", "uploaded": 100},
            {"owner": {"k": primary}, "status": "active", "uploaded": 100},
            {"owner": None, "status": "active", "uploaded": 100},
            {"owner": "", "status": "active", "uploaded": 100},
            {"owner": "  ", "status": "active", "uploaded": 100},
            {"status": "active", "uploaded": 100},
            {"status": "deleted", "uploaded": 100},
        ]
        for bad_meta in bad_records:
            with self.subTest(backup_meta=bad_meta), self.assertRaisesRegex(
                ValueError, "invalid primary owner"
            ):
                self.import_backup(
                    {
                        f"blob:{h}": bad_meta,
                        f"refs:{h}": [co_owner],
                    }
                )

        # Live B2 stream also rejects malformed, null, blank, or missing primary owner
        # on live metadata with a valid co-owner before writing any objects or advancing checkpoint.
        def fake_urlopen(req, timeout=20):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            parsed = urllib.parse.urlparse(url)
            qs = urllib.parse.parse_qs(parsed.query)
            prefix = qs.get("prefix", [""])[0]
            if prefix == "blob":
                payload = {"data": [f"blob:{h}"], "meta": {"next_cursor": "page-two"}}
            elif prefix == "refs:":
                payload = {"data": [f"refs:{h}"], "meta": {}}
            else:
                payload = {"data": [], "meta": {}}
            return io.BytesIO(json.dumps(payload).encode("utf-8"))

        for bad_meta in (
            {"owner": [primary], "status": "active", "uploaded": 100},
            {"owner": None, "status": "active", "uploaded": 100},
            {"owner": "", "status": "active", "uploaded": 100},
            {"owner": "  ", "status": "active", "uploaded": 100},
            {"status": "active", "uploaded": 100},
            {"status": "deleted", "uploaded": 100},
        ):
            source = {
                f"blob:{h}": bad_meta,
                f"refs:{h}": [co_owner],
            }
            with self.subTest(live_meta=bad_meta), tempfile.TemporaryDirectory() as tmp:
                cursor_file = Path(tmp) / "cursor.txt"
                cursor_file.write_text("page-one\n", encoding="utf-8")
                store = FakeB2Store("synthetic-bucket")
                client = B2S3Client(
                    region="us-east-005",
                    bucket=store.bucket,
                    key_id="synthetic",
                    app_key="synthetic",
                    opener=store.opener,
                )
                with patch("urllib.request.urlopen", side_effect=fake_urlopen), patch(
                    "migrate_kv_to_b2.fetch_fastly_key",
                    side_effect=lambda _, __, k: source.get(k),
                ), self.assertRaisesRegex(ValueError, "invalid primary owner"):
                    stream_fastly_blobs_to_b2("store", "synthetic", client, cursor_file=cursor_file)
                self.assertEqual(store.objects, {})
                self.assertEqual(cursor_file.read_text(encoding="utf-8").strip(), "page-one")


if __name__ == "__main__":
    unittest.main()
