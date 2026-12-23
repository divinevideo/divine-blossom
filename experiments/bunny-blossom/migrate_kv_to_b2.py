#!/usr/bin/env python3
"""Migrate Blossom metadata & quarantine holds from Fastly KV into Backblaze B2 KV bucket.

Writes the exact object layout consumed by `B2Catalog` (`b2_catalog.ts`):
  - `<prefix>blob/<hash>.json`
  - `<prefix>owners/<owner>/<revTs>_<hash>`
  - `<prefix>owner_generation/<owner>`
  - `<prefix>recent/<revTs>_<hash>`
  - `<prefix>quarantine/<hash>/<url-encoded-hold-id>`

Uses pure Python stdlib S3 SigV4 (no external packages required) and supports
parallel workers, bounded/resumable cursor migration, dry-run, and readback verification.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime as dt
import hashlib
import hmac
from itertools import islice
import json
import os
from pathlib import Path
import sys
import time
import uuid
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

from migrate_kv_to_sql import (
    DERIVED_AUDIO_ERROR,
    HASH_RE,
    ORPHAN_REFS_ERROR,
    assert_no_fastly_derived_audio,
    extract_active_quarantine_holds,
    fetch_fastly_kv_quarantine_holds,
    fetch_fastly_kv_tombstones,
    iter_fastly_kv_keys,
    parse_owner_refs,
    read_kv_backup,
    transform_kv_blob,
)

MAX_UPLOADED_TS = 9_999_999_999


def rev_timestamp(uploaded: int) -> str:
    clamped = max(0, min(MAX_UPLOADED_TS, int(uploaded)))
    return f"{MAX_UPLOADED_TS - clamped:010d}"


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_signing_key(secret_key: str, date_stamp: str, region: str, service: str = "s3") -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


class B2S3Client:
    """Minimal stdlib S3 SigV4 client for Backblaze B2 KV objects."""

    def __init__(
        self,
        *,
        region: str,
        bucket: str,
        key_id: str,
        app_key: str,
        prefix: str = "",
        timeout: float = 20.0,
        opener: Callable[[urllib.request.Request, float], tuple[int, bytes]] | None = None,
    ) -> None:
        if prefix and not prefix.endswith("/"):
            raise ValueError("prefix must be empty or end with '/'")
        self.region = region
        self.bucket = bucket
        self.host = f"s3.{region}.backblazeb2.com"
        self.key_id = key_id
        self.app_key = app_key
        self.prefix = prefix
        self.timeout = timeout
        self._opener = opener

    def _encode_path(self, rel_key: str) -> str:
        full_key = f"{self.prefix}{rel_key}"
        encoded = "/".join(urllib.parse.quote(seg, safe="-_.~") for seg in full_key.split("/"))
        return f"/{self.bucket}/{encoded}"

    def _signed_request(
        self,
        method: str,
        rel_key: str,
        body: bytes = b"",
        content_type: str | None = None,
    ) -> urllib.request.Request:
        now = dt.datetime.now(dt.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        canonical_uri = self._encode_path(rel_key)
        payload_hash = hashlib.sha256(body).hexdigest()

        headers: dict[str, str] = {
            "host": self.host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if content_type:
            headers["content-type"] = content_type
            headers["cache-control"] = "private, no-store"

        signed_keys = sorted(headers.keys())
        canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in signed_keys)
        signed_headers = ";".join(signed_keys)
        canonical_request = "\n".join(
            [method, canonical_uri, "", canonical_headers, signed_headers, payload_hash]
        )
        credential_scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )
        signing_key = _sigv4_signing_key(self.app_key, date_stamp, self.region)
        signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        auth_header = (
            f"AWS4-HMAC-SHA256 Credential={self.key_id}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )

        req_headers = {
            "Authorization": auth_header,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if content_type:
            req_headers["Content-Type"] = content_type
            req_headers["Cache-Control"] = "private, no-store"

        url = f"https://{self.host}{canonical_uri}"
        return urllib.request.Request(
            url,
            data=body if method == "PUT" else None,
            headers=req_headers,
            method=method,
        )

    def _send(self, req: urllib.request.Request) -> tuple[int, bytes]:
        if self._opener is not None:
            return self._opener(req, self.timeout)
        last_err: Exception | None = None
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return resp.status, resp.read()
            except urllib.error.HTTPError as exc:
                if exc.code in (429, 500, 502, 503, 504) and attempt < 3:
                    time.sleep(0.5 * (2**attempt))
                    last_err = exc
                    continue
                return exc.code, exc.read()
            except urllib.error.URLError as exc:
                if attempt < 3:
                    time.sleep(0.5 * (2**attempt))
                    last_err = exc
                    continue
                raise
        assert last_err is not None
        raise last_err

    def put_bytes(self, rel_key: str, body: bytes, content_type: str = "application/json") -> None:
        req = self._signed_request("PUT", rel_key, body=body, content_type=content_type)
        status, payload = self._send(req)
        if status not in (200, 201, 204):
            raise RuntimeError(f"B2 PUT {rel_key} failed ({status}): {payload[:200]!r}")

    def get_bytes(self, rel_key: str) -> bytes | None:
        req = self._signed_request("GET", rel_key)
        status, payload = self._send(req)
        if status == 404:
            return None
        if status != 200:
            raise RuntimeError(f"B2 GET {rel_key} failed ({status}): {payload[:200]!r}")
        return payload


def build_b2_objects_for_record(record: dict[str, Any]) -> list[tuple[str, bytes, str]]:
    """Return `(rel_key, body, content_type)` objects matching `B2Catalog`'s layout."""
    h = record["hash"].lower()
    uploaded = int(record.get("uploaded", 0))
    rev_ts = rev_timestamp(uploaded)
    objs: list[tuple[str, bytes, str]] = [
        (f"blob/{h}.json", json.dumps(record, separators=(",", ":")).encode("utf-8"), "application/json"),
        (f"recent/{rev_ts}_{h}", b"", "application/octet-stream"),
    ]
    for owner in record.get("owners", []):
        # Invalidate clean scans from before this offline import.
        objs.append((f"owner_generation/{owner.lower()}", uuid.uuid4().hex.encode(), "text/plain"))
        objs.append((f"owners/{owner.lower()}/{rev_ts}_{h}", b"", "application/octet-stream"))
    return objs


def build_b2_object_for_quarantine(
    blob_hash: str, hold_id: str, created_at: int
) -> tuple[str, bytes, str]:
    h = blob_hash.lower()
    enc_hold = urllib.parse.quote(hold_id.strip(), safe="")
    payload = json.dumps(
        {"hash": h, "hold_id": hold_id, "created_at": created_at},
        separators=(",", ":"),
    ).encode("utf-8")
    return (f"quarantine/{h}/{enc_hold}", payload, "application/json")


def fetch_fastly_key(store_id: str, token: str, key: str) -> Any | None:
    req = urllib.request.Request(
        f"https://api.fastly.com/resources/stores/kv/{store_id}/keys/{urllib.parse.quote(key, safe='')}",
        headers={"Fastly-Key": token},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            value = json.loads(resp.read().decode("utf-8"))
            if value is None and key.startswith("refs:"):
                raise ValueError("invalid ownership references")
            return value
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def migrate_to_b2(
    entries: list[tuple[str, dict[str, Any]]],
    *,
    b2: B2S3Client | None,
    tombstones: set[str] | None = None,
    quarantine_holds: list[tuple[str, str, int, bool] | tuple[str, str]] | None = None,
    refs_by_hash: dict[str, list[str]] | None = None,
    workers: int = 16,
    dry_run: bool = False,
    verify_sample: int = 0,
    now_ts: int | None = None,
) -> dict[str, int]:
    tombstones = tombstones or set()
    refs_by_hash = refs_by_hash or {}
    now_secs = now_ts if now_ts is not None else int(time.time())
    all_objects: list[tuple[str, bytes, str]] = []
    blob_records: dict[str, dict[str, Any]] = {}
    quarantine_pairs: list[tuple[str, str]] = []
    for item in quarantine_holds or ():
        if len(item) == 4:
            h, hid, _version, active = item
            if active:
                quarantine_pairs.append((h, hid))
        else:
            quarantine_pairs.append(item)
    skipped = 0

    for kv_key, raw in entries:
        if kv_key.startswith("quarantine:v1:"):
            quarantine_pairs.extend(extract_active_quarantine_holds(kv_key, raw))
            continue
        if kv_key.startswith(("audio_map:", "audio_refs:")):
            raise ValueError(DERIVED_AUDIO_ERROR)
        h_key = kv_key[len("blob:") :].strip().lower() if kv_key.startswith("blob:") else ""
        rec = transform_kv_blob(
            kv_key,
            raw,
            extra_owners=refs_by_hash.get(h_key, ()),
            is_tombstone=h_key in tombstones,
        )
        if rec is None:
            skipped += 1
            continue
        blob_records[rec["hash"]] = rec
        all_objects.extend(build_b2_objects_for_record(rec))

    # Preserve tombstone-only hashes even when no `blob:<hash>` entry exists.
    for h in sorted(tombstones - set(blob_records)):
        if HASH_RE.fullmatch(h):
            rec = transform_kv_blob(
                f"blob:{h}",
                {"status": "deleted"},
                extra_owners=refs_by_hash.get(h, ()),
                is_tombstone=True,
            )
            if rec is not None:
                blob_records[rec["hash"]] = rec
                all_objects.extend(build_b2_objects_for_record(rec))

    # Fail closed when nonempty owner references lack blob metadata or a tombstone.
    for h, owners in sorted(refs_by_hash.items()):
        if owners and h not in blob_records:
            raise ValueError(ORPHAN_REFS_ERROR)

    # Deduplicate quarantine holds preserving order
    seen_holds: set[tuple[str, str]] = set()
    unique_holds: list[tuple[str, str]] = []
    for h, hid in quarantine_pairs:
        pair = (h.lower(), hid)
        if pair not in seen_holds:
            seen_holds.add(pair)
            unique_holds.append(pair)
            all_objects.append(build_b2_object_for_quarantine(pair[0], pair[1], now_secs))

    if not dry_run:
        if b2 is None:
            raise ValueError("B2S3Client required unless --dry-run")
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futs = [pool.submit(b2.put_bytes, k, body, ctype) for k, body, ctype in all_objects]
            for fut in as_completed(futs):
                fut.result()

        if verify_sample > 0:
            checked = 0
            for h, expected in list(blob_records.items())[:verify_sample]:
                raw_bytes = b2.get_bytes(f"blob/{h}.json")
                if raw_bytes is None:
                    raise RuntimeError(f"Verification failed: blob/{h}.json missing in B2")
                got = json.loads(raw_bytes.decode("utf-8"))
                if got != expected:
                    raise RuntimeError(f"Verification mismatch for blob/{h}.json")
                checked += 1
            for h, hid in unique_holds[:verify_sample]:
                enc_hold = urllib.parse.quote(hid.strip(), safe="")
                raw_bytes = b2.get_bytes(f"quarantine/{h}/{enc_hold}")
                if raw_bytes is None:
                    raise RuntimeError(f"Verification failed: quarantine/{h}/{enc_hold} missing in B2")
                checked += 1

    return {
        "blobs": len(blob_records),
        "quarantine_holds": len(unique_holds),
        "objects_written": 0 if dry_run else len(all_objects),
        "skipped": skipped,
    }


def assert_no_orphan_fastly_refs(
    store_id: str,
    token: str,
    tombstones: set[str],
    *,
    page_size: int = 1000,
) -> None:
    """Fail closed if any nonempty `refs:<hash>` lacks both `blob:<hash>` metadata and a tombstone."""
    for key in iter_fastly_kv_keys(store_id, token, prefix="refs:", page_size=page_size):
        h = key[len("refs:") :]
        if not HASH_RE.fullmatch(h):
            raise ValueError("invalid or noncanonical Fastly refs key")
        if h in tombstones:
            continue
        refs = fetch_fastly_key(store_id, token, key)
        owners = parse_owner_refs(refs) if refs is not None else []
        if not owners:
            continue
        raw_blob = fetch_fastly_key(store_id, token, f"blob:{h}")
        if not isinstance(raw_blob, dict):
            raise ValueError(ORPHAN_REFS_ERROR)


def stream_fastly_blobs_to_b2(
    store_id: str,
    token: str,
    b2: B2S3Client | None,
    *,
    max_pages: int = 0,
    page_size: int = 1000,
    allow_truncated: bool = False,
    cursor_file: Path | None = None,
    workers: int = 16,
    dry_run: bool = False,
    skip_existing: bool = False,
    verify_sample: int = 0,
    tombstones: set[str] | None = None,
) -> dict[str, int]:
    """Stream Fastly KV `blob:*` pages directly into B2 with resumable cursor checkpoints."""
    assert_no_fastly_derived_audio(store_id, token, page_size=page_size)
    tombstones = tombstones or set()
    assert_no_orphan_fastly_refs(store_id, token, tombstones, page_size=page_size)
    cursor: str | None = None
    if cursor_file and cursor_file.exists():
        saved = cursor_file.read_text(encoding="utf-8").strip()
        cursor = saved or None

    pages = 0
    started = time.monotonic()
    totals = {"pages": 0, "blobs": 0, "objects_written": 0, "skipped": 0, "existing": 0, "verified": 0}
    samples_budget = max(0, verify_sample)

    def verify_records(records: list[dict[str, Any]]) -> None:
        if dry_run or b2 is None or not records:
            return
        for expected in records:
            h = expected["hash"]
            raw_bytes = b2.get_bytes(f"blob/{h}.json")
            if raw_bytes is None:
                raise RuntimeError(f"Verification failed: blob/{h}.json missing in B2")
            if json.loads(raw_bytes.decode("utf-8")) != expected:
                raise RuntimeError(f"Verification mismatch for blob/{h}.json")
            totals["verified"] += 1

    def process_key(kv_key: str) -> tuple[str, dict[str, Any] | None, int]:
        h = kv_key[len("blob:") :].strip().lower()
        held = h in tombstones
        existing = None
        if skip_existing and not dry_run and b2 is not None:
            existing = b2.get_bytes(f"blob/{h}.json")
        raw = fetch_fastly_key(store_id, token, kv_key)
        if raw is None and held:
            raw = {"status": "deleted"}
        if raw is None:
            if existing is not None:
                raise ValueError("cannot verify Fastly blob metadata")
            refs = fetch_fastly_key(store_id, token, f"refs:{h}")
            if refs is not None and parse_owner_refs(refs):
                raise ValueError(ORPHAN_REFS_ERROR)
            return "skipped", None, 0
        if not isinstance(raw, dict):
            raise ValueError("cannot verify Fastly blob metadata")
        refs = fetch_fastly_key(store_id, token, f"refs:{h}")
        rec = transform_kv_blob(
            kv_key, raw, extra_owners=parse_owner_refs(refs) if refs is not None else [],
            is_tombstone=held,
        )
        if rec is None:
            return "skipped", None, 0
        objs = build_b2_objects_for_record(rec)
        if existing is not None:
            if json.loads(existing) != rec:
                kind = "tombstone" if held else "blob"
                raise RuntimeError(f"existing B2 metadata conflicts with a Fastly {kind}")
            # An interrupted import may have written the row but missed its indexes.
            objs = objs[1:]
        if not dry_run:
            assert b2 is not None
            for rel_key, body, ctype in objs:
                b2.put_bytes(rel_key, body, ctype)
        return "existing" if existing is not None else "written", rec, 0 if dry_run else len(objs)

    def process_batch(blob_keys: list[str]) -> None:
        nonlocal samples_budget
        batch_samples: list[dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futs = [pool.submit(process_key, k) for k in blob_keys]
            # Collect in deterministic input order rather than worker completion
            # order so retries of a frozen inventory verify the exact same samples.
            for fut in futs:
                outcome, rec, written = fut.result()
                if rec is None:
                    totals["skipped"] += 1
                else:
                    totals["existing" if outcome == "existing" else "blobs"] += 1
                    totals["objects_written"] += written
                    if samples_budget > 0:
                        batch_samples.append(rec)
                        samples_budget -= 1
        verify_records(batch_samples)

    # The blob cursor cannot cover tombstone-only hashes. Replay the full hold
    # inventory in deterministic order on resume, fetching any surviving metadata
    # before falling back.
    held_keys = (f"blob:{h}" for h in sorted(tombstones))
    while batch := list(islice(held_keys, max(1, page_size))):
        process_batch(batch)

    while True:
        if max_pages > 0 and pages >= max_pages:
            if cursor and not allow_truncated:
                raise RuntimeError(
                    f"Fastly KV scan stopped at {max_pages} pages (pass --allow-truncated or --max-pages 0)"
                )
            break

        params: dict[str, str] = {"prefix": "blob", "limit": str(page_size)}
        if cursor:
            params["cursor"] = cursor
        qs = urllib.parse.urlencode(params)
        req = urllib.request.Request(
            f"https://api.fastly.com/resources/stores/kv/{store_id}/keys?{qs}",
            headers={"Fastly-Key": token, "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            page = json.loads(resp.read().decode("utf-8"))

        blob_keys = []
        for key in page.get("data", []):
            if not isinstance(key, str) or not key.startswith("blob:"):
                continue
            h = key[len("blob:") :]
            # Point lookups for holds and references depend on canonical keys.
            if not HASH_RE.fullmatch(h):
                raise ValueError("invalid or noncanonical Fastly blob key, reconcile before import")
            if h not in tombstones:
                blob_keys.append(key)
        process_batch(blob_keys)

        pages += 1
        totals["pages"] = pages
        elapsed = max(0.001, time.monotonic() - started)
        rate = (totals["blobs"] + totals["existing"]) / elapsed
        print(
            f"[page {pages}] migrated={totals['blobs']} existing={totals['existing']} "
            f"skipped={totals['skipped']} objs={totals['objects_written']} rate={rate:.1f}/s",
            file=sys.stderr,
        )
        cursor = (page.get("meta") or {}).get("next_cursor")
        if cursor_file and not dry_run:
            cursor_file.write_text((cursor or "") + "\n", encoding="utf-8")
        if not cursor:
            break

    return totals


def load_b2_config(key_file: Path | None) -> dict[str, str]:
    if key_file is not None:
        doc = json.loads(key_file.read_text(encoding="utf-8"))
        return {
            "region": doc.get("region") or os.environ.get("B2_KV_REGION", "us-east-005"),
            "bucket": doc["bucket"],
            "key_id": doc["applicationKeyId"],
            "app_key": doc["applicationKey"],
        }
    return {
        "region": os.environ.get("B2_KV_REGION", "us-east-005"),
        "bucket": os.environ["B2_KV_BUCKET"],
        "key_id": os.environ["B2_KV_KEY_ID"],
        "app_key": os.environ["B2_KV_KEY"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--from-backup", type=Path, help="Local JSON map of KV key -> JSON object")
    parser.add_argument("--kv-store-id", help="Fastly KV store ID (reads FASTLY_API_TOKEN from env)")
    parser.add_argument("--b2-key-file", type=Path, help="Path to B2 scoped key JSON file")
    parser.add_argument("--b2-prefix", default="", help="Optional B2 key prefix ending in '/'")
    parser.add_argument("--quarantine-only", action="store_true", help="Migrate only quarantine:v1:* holds")
    parser.add_argument("--max-pages", type=int, default=0, help="Max Fastly KV list pages (0 = full scan)")
    parser.add_argument("--page-size", type=int, default=100, help="Fastly KV keys per page")
    parser.add_argument("--allow-truncated", action="store_true", help="Allow stopping early at --max-pages")
    parser.add_argument("--cursor-file", type=Path, help="Checkpoint file for resumable blob:* streaming")
    parser.add_argument("--workers", type=int, default=16, help="Concurrent HTTP workers")
    parser.add_argument("--skip-existing", action="store_true", help="Preserve matching B2 records and repair indexes, stopping on conflicts")
    parser.add_argument("--verify-sample", type=int, default=5, help="Readback-verify N migrated items in B2")
    parser.add_argument("--dry-run", action="store_true", help="Transform without writing to B2")
    args = parser.parse_args(argv)

    if bool(args.from_backup) == bool(args.kv_store_id):
        parser.error("Provide exactly one of --from-backup or --kv-store-id")

    if args.skip_existing and (args.from_backup or args.quarantine_only):
        parser.error("--skip-existing requires live blob import with --kv-store-id")

    b2: B2S3Client | None = None
    if not args.dry_run:
        cfg = load_b2_config(args.b2_key_file)
        b2 = B2S3Client(
            region=cfg["region"],
            bucket=cfg["bucket"],
            key_id=cfg["key_id"],
            app_key=cfg["app_key"],
            prefix=args.b2_prefix,
        )

    if args.from_backup:
        entries, tombstones, refs_by_hash, holds = read_kv_backup(
            args.from_backup, quarantine_only=args.quarantine_only
        )
        summary = migrate_to_b2(
            entries,
            b2=b2,
            tombstones=tombstones,
            refs_by_hash=refs_by_hash,
            quarantine_holds=holds,
            workers=args.workers,
            dry_run=args.dry_run,
            verify_sample=args.verify_sample,
        )
        print(json.dumps(summary, indent=2))
        return 0

    token = os.environ.get("FASTLY_API_TOKEN", "").strip()
    if not token:
        parser.error("FASTLY_API_TOKEN env var is required with --kv-store-id")

    holds = fetch_fastly_kv_quarantine_holds(
        args.kv_store_id,
        token,
        max_pages=args.max_pages if args.quarantine_only else 0,
        page_size=args.page_size,
        allow_truncated=args.allow_truncated if args.quarantine_only else False,
    )
    q_summary = migrate_to_b2(
        [],
        b2=b2,
        quarantine_holds=holds,
        workers=args.workers,
        dry_run=args.dry_run,
        verify_sample=args.verify_sample,
    )
    if args.quarantine_only:
        print(json.dumps(q_summary, indent=2))
        return 0

    # Lowercase point lookups cannot distinguish missing refs from a case variant.
    for key in iter_fastly_kv_keys(args.kv_store_id, token, prefix="refs:", page_size=args.page_size):
        if not HASH_RE.fullmatch(key[len("refs:") :]):
            raise ValueError("invalid or noncanonical Fastly refs key")
    assert_no_fastly_derived_audio(args.kv_store_id, token, page_size=args.page_size)
    tombstones = fetch_fastly_kv_tombstones(args.kv_store_id, token, max_pages=0, page_size=args.page_size)
    b_summary = stream_fastly_blobs_to_b2(
        args.kv_store_id,
        token,
        b2,
        max_pages=args.max_pages,
        page_size=args.page_size,
        allow_truncated=args.allow_truncated,
        cursor_file=args.cursor_file,
        workers=args.workers,
        dry_run=args.dry_run,
        skip_existing=args.skip_existing,
        verify_sample=args.verify_sample,
        tombstones=tombstones,
    )
    print(json.dumps({"quarantine": q_summary, "blobs": b_summary}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
