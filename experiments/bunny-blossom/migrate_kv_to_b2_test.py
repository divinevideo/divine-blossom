#!/usr/bin/env python3
"""Unit tests for migrate_kv_to_b2.py (Fastly KV -> Backblaze B2 KV bucket)."""

from __future__ import annotations

import json
import unittest
import urllib.parse

from migrate_kv_to_b2 import (
    B2S3Client,
    build_b2_object_for_quarantine,
    build_b2_objects_for_record,
    migrate_to_b2,
    rev_timestamp,
)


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


if __name__ == "__main__":
    unittest.main()
