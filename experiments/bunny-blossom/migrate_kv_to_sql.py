#!/usr/bin/env python3
"""Migrate Divine Blossom metadata from Fastly KV (blossom_metadata) into the Bunny SQL schema.

Supports:
  - Reading directly from a local JSON backup (scripts/backup_kv_store.py format) via --from-backup
  - Reading live paginated keys from Fastly KV API via --kv-store-id (uses FASTLY_API_TOKEN)
  - Writing to local SQLite (--sqlite-path) OR remote libSQL/Bunny DB HTTP pipeline (--sql-url + SQL_TOKEN env)
  - Safe --dry-run mode and idempotent upserts (preserves higher revisions if already present)

Never logs credentials, owner pubkeys, or real object hashes in aggregate summaries.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sqlite3
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterable

HASH_RE = re.compile(r"^[0-9a-f]{64}$")

STATUS_MAP = {
    "active": "active",
    "restricted": "restricted",
    "pending": "pending",
    "banned": "banned",
    "deleted": "deleted",
    "age_restricted": "age_restricted",
    "agerestricted": "age_restricted",
}


def parse_unix_ts(value: Any) -> int:
    if isinstance(value, int) and value >= 0:
        return value
    if isinstance(value, str) and value.strip():
        raw = value.strip()
        if raw.isdigit():
            return int(raw)
        try:
            parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return max(0, int(parsed.timestamp()))
        except ValueError:
            pass
    return 0


def transform_kv_blob(
    kv_key: str,
    raw_meta: dict[str, Any],
    extra_owners: Iterable[str] = (),
    is_tombstone: bool = False,
) -> dict[str, Any] | None:
    """Convert a Fastly KV `blob:<hash>` JSON entry into a normalized Bunny SQL BlobRecord."""
    if not kv_key.startswith("blob:"):
        return None
    hash_val = kv_key[len("blob:"):].strip().lower()
    if not HASH_RE.fullmatch(hash_val):
        return None

    raw_status_val = raw_meta.get("status")
    has_raw_status = isinstance(raw_status_val, str) and bool(raw_status_val.strip())
    status = STATUS_MAP.get(raw_status_val.strip().lower()) if has_raw_status else None
    if not status and not is_tombstone:
        kind = "unrecognized" if has_raw_status else "missing"
        raise ValueError(f"{kind} blob status for {hash_val}, reconcile before import")
    owner_private = raw_meta.get("owner_private", False)
    if not isinstance(owner_private, bool):
        raise ValueError(f"invalid owner_private for {hash_val}, reconcile before import")
    # Bunny hides "Only me" media through its owner-only state (ownerOnlyStatus in types.ts).
    if owner_private and status not in ("banned", "deleted"):
        status = "restricted"

    owners: list[str] = []
    has_owner_key = "owner" in raw_meta
    raw_owner = raw_meta.get("owner")
    if has_owner_key or not is_tombstone:
        if isinstance(raw_owner, str) and HASH_RE.fullmatch(raw_owner.strip().lower()):
            owners.append(raw_owner.strip().lower())
        elif not (
            is_tombstone
            and (raw_owner is None or (isinstance(raw_owner, str) and not raw_owner.strip()))
        ):
            raise ValueError(f"invalid primary owner for {hash_val}, reconcile before import")
    # Fastly KV can embed co-owners as well as storing separate refs.
    # Match parseFastlyKvBlob's primary, embedded, then external order.
    owners.extend(parse_owner_refs(raw_meta.get("owners", [])))
    owners.extend(parse_owner_refs(list(extra_owners)))
    owners = list(dict.fromkeys(owners))

    uploaded = parse_unix_ts(raw_meta.get("uploaded"))
    size = int(raw_meta.get("size") or 0)
    mime_type = str(raw_meta.get("type") or "application/octet-stream")

    record: dict[str, Any] = {
        "revision": 1,
        "hash": hash_val,
        "size": max(0, size),
        "type": mime_type,
        "uploaded": uploaded,
        "owners": owners,
        "status": "deleted" if is_tombstone else status,
        "ageRestricted": (not is_tombstone) and status == "age_restricted",
        "held": bool(is_tombstone),
        "gate": None,
        "cleanupPending": False,
    }
    if owner_private:
        record["ownerPrivate"] = True
    for src, dst in (
        ("thumbnail", "thumbnail"),
        ("dim", "dim"),
        ("c2pa_manifest_id", "c2paManifestId"),
        ("moderation", "moderation"),
        ("archive_storage", "archiveStorage"),
        ("video_encoding_allowed", "videoEncodingAllowed"),
        ("transcode_status", "transcodeStatus"),
        ("transcode_generation", "transcodeGeneration"),
        ("transcode_error_code", "transcodeErrorCode"),
        ("transcode_error_message", "transcodeErrorMessage"),
        ("transcode_last_attempt_at", "transcodeLastAttemptAt"),
        ("transcode_attempt_count", "transcodeAttemptCount"),
        ("transcode_terminal", "transcodeTerminal"),
        ("transcript_status", "transcriptStatus"),
        ("transcript_generation", "transcriptGeneration"),
        ("transcript_error_code", "transcriptErrorCode"),
        ("transcript_error_message", "transcriptErrorMessage"),
        ("transcript_last_attempt_at", "transcriptLastAttemptAt"),
        ("transcript_attempt_count", "transcriptAttemptCount"),
        ("transcript_terminal", "transcriptTerminal"),
    ):
        if raw_meta.get(src) is not None:
            record[dst] = raw_meta[src]

    return record


# Previously imported rows may be missing source owners. Detect conflicts
# without restoring a reference that the runtime intentionally detached.
# Trigger a constraint error inside the transaction when a conflict exists so
# both local SQLite and remote Hrana batches abort and ROLLBACK before COMMIT.
TOMBSTONE_CONFLICT = """
INSERT INTO blobs(hash)
SELECT NULL WHERE NOT EXISTS (
    SELECT 1 FROM blobs b WHERE b.hash = ? AND b.held = 1 AND b.status = 'deleted'
      AND json_extract(b.body, '$.held') = 1 AND json_extract(b.body, '$.status') = 'deleted'
      AND NOT EXISTS (
          SELECT 1 FROM json_each(?) src
          WHERE NOT EXISTS (
              SELECT 1 FROM blob_owners o WHERE o.hash = b.hash AND o.owner = src.value
          ) OR NOT EXISTS (
              SELECT 1 FROM json_each(
                  CASE WHEN json_type(b.body, '$.owners') = 'array'
                       THEN json_extract(b.body, '$.owners')
                       ELSE json_array(json_extract(b.body, '$.owner')) END
              ) canonical WHERE lower(canonical.value) = src.value
          )
      )
)
"""
# The upsert keeps an existing row, so a row seeded before its owner chose
# "Only me" would stay public. Abort the import instead.
OWNER_PRIVATE_CONFLICT = """
INSERT INTO blobs(hash)
SELECT NULL WHERE NOT EXISTS (
    SELECT 1 FROM blobs b WHERE b.hash = ?
      AND (b.status IN ('banned', 'deleted') OR json_extract(b.body, '$.ownerPrivate') = 1)
)
"""
OWNER_PRIVATE_ERROR = "SQL row predates its owner-only source state, reconcile before import"
RECONCILE_ERROR = "SQL tombstone differs from source, reconcile ownership and holds before enabling deletes"
ORPHAN_REFS_ERROR = "nonempty Fastly owner references lack blob metadata or tombstone, reconcile before import"
QUARANTINE_CONFLICT = """
INSERT INTO quarantine_holds(hash, hold_id, version, active, created_at)
SELECT NULL, NULL, 1, 1, 0
WHERE EXISTS (
    SELECT 1 FROM quarantine_holds
    WHERE hash = ? AND hold_id = ? AND version = ? AND active != ?
)
"""
QUARANTINE_CAPACITY = """
INSERT INTO quarantine_holds(hash, hold_id, version, active, created_at)
SELECT NULL, NULL, 1, 1, 0
WHERE NOT EXISTS (
    SELECT 1 FROM quarantine_holds WHERE hash = ? AND hold_id = ?
) AND (
    SELECT COUNT(*) FROM quarantine_holds WHERE hash = ?
) >= 128
"""
QUARANTINE_CONFLICT_ERROR = (
    "SQL quarantine hold conflicts with source at the same version, reconcile before import"
)
QUARANTINE_CAPACITY_ERROR = (
    "SQL quarantine hold record would exceed 128 distinct hold IDs after merge"
)


def build_quarantine_upsert_statements(
    hash_val: str,
    hold_id: str,
    version: int,
    active: bool,
    now_ts: int,
) -> list[tuple[str, list[Any]]]:
    active_int = 1 if active else 0
    return [
        (QUARANTINE_CONFLICT, [hash_val, hold_id, version, active_int]),
        (QUARANTINE_CAPACITY, [hash_val, hold_id, hash_val]),
        (
            """INSERT INTO quarantine_holds(hash, hold_id, version, active, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(hash, hold_id) DO UPDATE SET
              version = excluded.version,
              active = excluded.active,
              created_at = excluded.created_at
            WHERE excluded.version > quarantine_holds.version""",
            [hash_val, hold_id, version, active_int, now_ts],
        ),
    ]


def build_upsert_statements(record: dict[str, Any]) -> list[tuple[str, list[Any]]]:
    """Produce parameterized SQL statements to idempotently seed a missing blob and its owners.

    Never overwrites an existing row (including runtime `revision = 1` promotions) and never
    re-inserts owners for a hash that already exists in `blobs`.
    """
    encoded = json.dumps(record, separators=(",", ":"), sort_keys=True)
    primary_owner = record["owners"][0] if record["owners"] else ""
    stmts: list[tuple[str, list[Any]]] = []
    for owner in record["owners"]:
        stmts.append((
            """INSERT OR IGNORE INTO blob_owners(owner, hash, uploaded)
            SELECT ?, ?, ? WHERE NOT EXISTS (
                SELECT 1 FROM blobs WHERE hash = ?
            )""",
            [owner, record["hash"], record["uploaded"], record["hash"]],
        ))
    stmts.append((
        """INSERT INTO blobs(
            hash, revision, status, age_restricted, held, size, mime_type, uploaded, owner,
            transcode_status, transcode_generation, transcript_status, transcript_generation,
            gate, cleanup_pending, body
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(hash) DO NOTHING""",
        [
            record["hash"],
            record["revision"],
            record["status"],
            1 if record["ageRestricted"] else 0,
            1 if record["held"] else 0,
            record["size"],
            record["type"],
            record["uploaded"],
            primary_owner,
            record.get("transcodeStatus"),
            record.get("transcodeGeneration"),
            record.get("transcriptStatus"),
            record.get("transcriptGeneration"),
            record["gate"],
            1 if record["cleanupPending"] else 0,
            encoded,
        ],
    ))
    if record["held"]:
        stmts.append((TOMBSTONE_CONFLICT, [record["hash"], json.dumps(record["owners"])]))
    if record.get("ownerPrivate"):
        stmts.append((OWNER_PRIVATE_CONFLICT, [record["hash"]]))
    return stmts


def _libsql_arg(val: Any) -> dict[str, Any]:
    if val is None:
        return {"type": "null"}
    if isinstance(val, int):
        return {"type": "integer", "value": str(val)}
    return {"type": "text", "value": str(val)}


def _is_constraint_step_error(err: Any) -> bool:
    if not isinstance(err, dict):
        return False
    code = str(err.get("code") or "")
    if code.startswith("SQLITE_CONSTRAINT"):
        return True
    message = str(err.get("message") or "").lower()
    return "constraint failed" in message


def execute_libsql_batch(sql_url: str, token: str, stmts: list[tuple[str, list[Any]]]) -> None:
    http_url = sql_url.replace("libsql://", "https://").rstrip("/") + "/v2/pipeline"
    # A pipeline alone does not stop later requests on error. Chain Hrana
    # steps so a failed owner insert cannot commit a blob without its index.
    steps = [{"stmt": {"sql": "BEGIN IMMEDIATE"}}]
    for sql, args in [*stmts, ("COMMIT", [])]:
        steps.append({
            "condition": {"type": "ok", "step": len(steps) - 1},
            "stmt": {"sql": sql, "args": [_libsql_arg(a) for a in args], "want_rows": False},
        })
    commit = len(steps) - 1
    steps.append({
        "condition": {"type": "not", "cond": {"type": "ok", "step": commit}},
        "stmt": {"sql": "ROLLBACK"},
    })
    requests_list = [{"type": "batch", "batch": {"steps": steps}}, {"type": "close"}]
    req = urllib.request.Request(
        http_url,
        data=json.dumps({"requests": requests_list}).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        result = json.loads(resp.read().decode())
    results = result.get("results", [])
    if len(results) != 2 or any(item.get("type") != "ok" for item in results):
        raise RuntimeError("libSQL pipeline failed or returned an incomplete response")
    batch = results[0]["response"]["result"]
    rows = batch["step_results"]
    step_errors = batch["step_errors"]
    for i, (sql, _) in enumerate(stmts, start=1):
        if i < len(step_errors) and _is_constraint_step_error(step_errors[i]):
            if sql == TOMBSTONE_CONFLICT:
                raise RuntimeError(RECONCILE_ERROR)
            if sql == OWNER_PRIVATE_CONFLICT:
                raise RuntimeError(OWNER_PRIVATE_ERROR)
            if sql == QUARANTINE_CONFLICT:
                raise RuntimeError(QUARANTINE_CONFLICT_ERROR)
            if sql == QUARANTINE_CAPACITY:
                raise RuntimeError(QUARANTINE_CAPACITY_ERROR)
    if any(step_errors) or len(rows) <= commit or any(r is None for r in rows[:commit + 1]):
        raise RuntimeError("libSQL import batch failed, verify the catalog before retrying")


def list_fastly_kv_keys(
    store_id: str,
    token: str,
    *,
    prefix: str,
    max_pages: int = 0,
    page_size: int = 100,
    allow_truncated: bool = False,
) -> list[str]:
    return list(iter_fastly_kv_keys(
        store_id, token, prefix=prefix, max_pages=max_pages, page_size=page_size,
        allow_truncated=allow_truncated,
    ))


def iter_fastly_kv_keys(
    store_id: str,
    token: str,
    *,
    prefix: str,
    max_pages: int = 0,
    page_size: int = 100,
    allow_truncated: bool = False,
) -> Iterable[str]:
    """List Fastly KV keys for a prefix. `max_pages=0` paginates until exhausted.

    Fastly's KV store `prefix` query parameter rejects colons (`:`) with HTTP 400, so send the
    colon-free prefix upstream and filter returned keys client-side by the full `prefix`.
    """
    api_prefix = prefix.split(":", 1)[0]
    cursor: str | None = None
    pages = 0
    while True:
        if max_pages > 0 and pages >= max_pages:
            if cursor and not allow_truncated:
                raise RuntimeError(
                    f"Fastly KV listing for prefix {prefix!r} truncated at {max_pages} pages "
                    "(pass --max-pages 0 for full scan or --allow-truncated for bounded sample)"
                )
            break
        params = {"prefix": api_prefix, "limit": str(page_size)}
        if cursor:
            params["cursor"] = cursor
        qs = urllib.parse.urlencode(params)
        req = urllib.request.Request(
            f"https://api.fastly.com/resources/stores/kv/{store_id}/keys?{qs}",
            headers={"Fastly-Key": token, "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            page = json.loads(resp.read().decode())
        for key in page.get("data", []):
            if isinstance(key, str) and key.startswith(prefix):
                yield key
        pages += 1
        cursor = page.get("meta", {}).get("next_cursor")
        if not cursor:
            break


def fetch_fastly_kv_entries(
    store_id: str,
    token: str,
    prefix: str = "blob:",
    max_pages: int = 0,
    page_size: int = 100,
    allow_truncated: bool = False,
    fail_on_error: bool = True,
) -> list[tuple[str, dict[str, Any]]]:
    entries: list[tuple[str, dict[str, Any]]] = []
    keys = list_fastly_kv_keys(
        store_id,
        token,
        prefix=prefix,
        max_pages=max_pages,
        page_size=page_size,
        allow_truncated=allow_truncated,
    )
    # Validate the complete key inventory before discarding null erasure fences.
    if prefix == "blob:":
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate Fastly blob key")
        if any(not HASH_RE.fullmatch(key[len(prefix):]) for key in keys):
            raise ValueError("invalid or noncanonical Fastly blob key")
    for key in keys:
        kreq = urllib.request.Request(
            f"https://api.fastly.com/resources/stores/kv/{store_id}/keys/{urllib.parse.quote(key, safe='')}",
            headers={"Fastly-Key": token},
        )
        try:
            with urllib.request.urlopen(kreq, timeout=15) as kr:
                meta = json.loads(kr.read().decode())
            if meta is None and key.startswith("blob:"):
                # Literal JSON `null` is a Fastly KV erasure generation fence; skip.
                continue
            if isinstance(meta, dict):
                entries.append((key, meta))
            elif fail_on_error:
                raise ValueError(f"Unexpected non-object KV value for key prefix {prefix!r}")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                continue
            if fail_on_error:
                raise
        except json.JSONDecodeError:
            if fail_on_error:
                raise
    return entries


def fetch_fastly_kv_tombstones(
    store_id: str,
    token: str,
    *,
    max_pages: int = 0,
    page_size: int = 100,
    allow_truncated: bool = False,
) -> set[str]:
    keys = list_fastly_kv_keys(
        store_id,
        token,
        prefix="tombstone:",
        max_pages=max_pages,
        page_size=page_size,
        allow_truncated=allow_truncated,
    )
    return {
        k[len("tombstone:"):].strip().lower()
        for k in keys
        if k.startswith("tombstone:") and HASH_RE.fullmatch(k[len("tombstone:"):].strip().lower())
    }


def extract_quarantine_holds(kv_key: str, raw: dict[str, Any]) -> list[tuple[str, str, int, bool]]:
    """Extract all versioned `(hash, hold_id, version, active)` rows from a `quarantine:v1:<hash>` KV entry (fail-closed)."""
    if not kv_key.startswith("quarantine:v1:"):
        return []
    hash_val = kv_key[len("quarantine:v1:"):].strip().lower()
    if not HASH_RE.fullmatch(hash_val):
        raise ValueError("invalid quarantine hash key")
    if set(raw) != {"version", "holds"} or type(raw["version"]) is not int or raw["version"] != 1:
        raise ValueError("unsupported quarantine state version")
    holds = raw.get("holds")
    if not isinstance(holds, dict) or len(holds) > 128:
        raise ValueError("corrupt quarantine holds map")
    out: list[tuple[str, str, int, bool]] = []
    for hold_id, entry in sorted(holds.items()):
        if (
            not re.fullmatch(r"[a-zA-Z0-9:_-]{1,128}", hold_id)
            or not isinstance(entry, dict)
            or set(entry) != {"version", "active"}
            or type(entry["version"]) is not int
            or not 1 <= entry["version"] <= 9_007_199_254_740_991
            or not isinstance(entry.get("active"), bool)
        ):
            raise ValueError("corrupt quarantine hold entry")
        out.append((hash_val, hold_id, entry["version"], entry["active"]))
    return out


def extract_active_quarantine_holds(kv_key: str, raw: dict[str, Any]) -> list[tuple[str, str]]:
    """Extract active `(hash, hold_id)` rows from a `quarantine:v1:<hash>` KV entry (fail-closed)."""
    return [
        (h, hold_id)
        for h, hold_id, _version, active in extract_quarantine_holds(kv_key, raw)
        if active
    ]


def fetch_fastly_kv_quarantine_holds(
    store_id: str,
    token: str,
    *,
    max_pages: int = 0,
    page_size: int = 100,
    allow_truncated: bool = False,
) -> list[tuple[str, str, int, bool]]:
    entries = fetch_fastly_kv_entries(
        store_id,
        token,
        prefix="quarantine:v1:",
        max_pages=max_pages,
        page_size=page_size,
        allow_truncated=allow_truncated,
        fail_on_error=True,
    )
    rows: list[tuple[str, str, int, bool]] = []
    seen_quarantine: set[str] = set()
    for key, raw in entries:
        if key.startswith("quarantine:v1:"):
            h = key[len("quarantine:v1:"):].strip().lower()
            if h in seen_quarantine:
                raise ValueError("duplicate normalized quarantine hash in Fastly KV")
            seen_quarantine.add(h)
        rows.extend(extract_quarantine_holds(key, raw))
    return rows


def parse_owner_refs(value: Any) -> list[str]:
    if not isinstance(value, list) or any(
        not isinstance(owner, str) or not HASH_RE.fullmatch(owner.strip().lower())
        for owner in value
    ):
        raise ValueError("invalid ownership references")
    return [owner.strip().lower() for owner in value]


def fetch_fastly_kv_refs(
    store_id: str,
    token: str,
    *,
    max_pages: int = 0,
    page_size: int = 100,
    allow_truncated: bool = False,
) -> dict[str, list[str]]:
    refs: dict[str, list[str]] = {}
    keys = list_fastly_kv_keys(
        store_id,
        token,
        prefix="refs:",
        max_pages=max_pages,
        page_size=page_size,
        allow_truncated=allow_truncated,
    )
    for key in keys:
        h = key[len("refs:"):]
        if not HASH_RE.fullmatch(h):
            raise ValueError("invalid or noncanonical Fastly refs key")
        kreq = urllib.request.Request(
            f"https://api.fastly.com/resources/stores/kv/{store_id}/keys/{urllib.parse.quote(key, safe='')}",
            headers={"Fastly-Key": token},
        )
        try:
            with urllib.request.urlopen(kreq, timeout=15) as kr:
                parsed = json.loads(kr.read().decode())
            refs[h] = parse_owner_refs(parsed)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                continue
            raise
    return refs


DERIVED_AUDIO_ERROR = (
    "Fastly KV contains derived-audio keys (audio_map:/audio_refs:); "
    "reconcile derived audio or implement derived-audio parity before importing for Bunny vanish"
)


def assert_no_fastly_derived_audio(
    store_id: str,
    token: str,
    *,
    page_size: int = 100,
) -> None:
    """Fail closed when Fastly KV holds derived-audio mappings not yet enforced by Bunny."""
    for key in iter_fastly_kv_keys(
        store_id,
        token,
        prefix="audio_",
        max_pages=0,
        page_size=page_size,
        allow_truncated=False,
    ):
        if key.startswith(("audio_map:", "audio_refs:")):
            raise ValueError(DERIVED_AUDIO_ERROR)


def fastly_kv_has_blob_or_tombstone(store_id: str, token: str, h: str) -> bool:
    """Point-check Fastly KV for a tombstone or non-null blob object on bounded scans."""
    for key, require_dict in ((f"tombstone:{h}", False), (f"blob:{h}", True)):
        kreq = urllib.request.Request(
            f"https://api.fastly.com/resources/stores/kv/{store_id}/keys/{urllib.parse.quote(key, safe='')}",
            headers={"Fastly-Key": token},
        )
        try:
            with urllib.request.urlopen(kreq, timeout=15) as kr:
                raw = kr.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                continue
            raise
        if not require_dict:
            return True
        parsed = json.loads(raw.decode())
        if isinstance(parsed, dict):
            return True
    return False


def migrate_entries(
    entries: list[tuple[str, dict[str, Any]]],
    *,
    tombstones: set[str] | None = None,
    refs_by_hash: dict[str, list[str]] | None = None,
    quarantine_holds: list[tuple[str, str, int, bool] | tuple[str, str]] | None = None,
    verify_unmatched_ref: Callable[[str], bool] | None = None,
    sqlite_path: Path | None = None,
    sql_url: str | None = None,
    sql_token: str | None = None,
    dry_run: bool = False,
) -> dict[str, int]:
    tombstones = tombstones or set()
    refs_by_hash = refs_by_hash or {}
    quarantine_holds = quarantine_holds or []
    records: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    skipped = 0
    for key, meta in entries:
        if key.startswith(("audio_map:", "audio_refs:")):
            raise ValueError(DERIVED_AUDIO_ERROR)
        h = key[len("blob:"):].strip().lower() if key.startswith("blob:") else ""
        rec = transform_kv_blob(
            key,
            meta,
            extra_owners=refs_by_hash.get(h, ()),
            is_tombstone=(h in tombstones),
        )
        if rec is None:
            skipped += 1
        else:
            if rec["hash"] in seen_hashes:
                raise ValueError("duplicate normalized blob hash, reconcile before import")
            seen_hashes.add(rec["hash"])
            records.append(rec)

    # Preserve tombstone-only hashes even when no `blob:<hash>` entry exists.
    for h in sorted(tombstones - seen_hashes):
        if HASH_RE.fullmatch(h):
            rec = transform_kv_blob(
                f"blob:{h}",
                {"status": "deleted"},
                extra_owners=refs_by_hash.get(h, ()),
                is_tombstone=True,
            )
            if rec is not None:
                seen_hashes.add(rec["hash"])
                records.append(rec)

    # Fail closed when nonempty owner references have no blob metadata or
    # tombstone (for example, an interrupted erasure leaving refs:<hash> behind
    # a missing or JSON null blob). On bounded live scans, point-verify
    # unmatched hashes against Fastly KV before declaring them orphaned.
    for h, owners in sorted(refs_by_hash.items()):
        if owners and h not in seen_hashes:
            if verify_unmatched_ref is not None and verify_unmatched_ref(h):
                continue
            raise ValueError(ORPHAN_REFS_ERROR)

    now_ts = int(dt.datetime.now(dt.timezone.utc).timestamp())
    hold_groups: dict[str, list[list[tuple[str, list[Any]]]]] = {}
    for item in quarantine_holds:
        if len(item) == 4:
            h, hold_id, version, active = item
        else:
            h, hold_id = item
            version, active = 1, True
        hold_groups.setdefault(h, []).append(
            build_quarantine_upsert_statements(h, hold_id, version, active, now_ts)
        )

    written = 0
    holds_written = 0
    if not dry_run:
        if sqlite_path is not None:
            schema = (Path(__file__).parent / "schema.sql").read_text()
            conn = sqlite3.connect(str(sqlite_path))
            try:
                columns = {row[1] for row in conn.execute("PRAGMA table_info(purge_outbox)")}
                if columns and "vanish_owner" not in columns:
                    conn.executescript(Path(__file__).with_name("upgrade_vanish.sql").read_text())
                elif columns and "deletion_revision" not in columns:
                    conn.execute("ALTER TABLE purge_outbox ADD COLUMN deletion_revision INTEGER")
                q_columns = {row[1] for row in conn.execute("PRAGMA table_info(quarantine_holds)")}
                if q_columns and ("version" not in q_columns or "active" not in q_columns):
                    if "version" not in q_columns:
                        conn.execute(
                            "ALTER TABLE quarantine_holds ADD COLUMN version INTEGER NOT NULL DEFAULT 1 "
                            "CHECK(version >= 1 AND version <= 9007199254740991)"
                        )
                    if "active" not in q_columns:
                        conn.execute(
                            "ALTER TABLE quarantine_holds ADD COLUMN active INTEGER NOT NULL DEFAULT 1 "
                            "CHECK(active IN (0, 1))"
                        )
                conn.executescript(schema)
                with conn:
                    for rec in records:
                        for sql, args in build_upsert_statements(rec):
                            try:
                                conn.execute(sql, args)
                            except sqlite3.IntegrityError as exc:
                                if sql == TOMBSTONE_CONFLICT:
                                    raise RuntimeError(RECONCILE_ERROR) from exc
                                if sql == OWNER_PRIVATE_CONFLICT:
                                    raise RuntimeError(OWNER_PRIVATE_ERROR) from exc
                                raise
                        written += 1
                    for group in hold_groups.values():
                        for stmts in group:
                            for sql, args in stmts:
                                try:
                                    conn.execute(sql, args)
                                except sqlite3.IntegrityError as exc:
                                    if sql == QUARANTINE_CONFLICT:
                                        raise RuntimeError(QUARANTINE_CONFLICT_ERROR) from exc
                                    if sql == QUARANTINE_CAPACITY:
                                        raise RuntimeError(QUARANTINE_CAPACITY_ERROR) from exc
                                    raise
                            holds_written += 1
            finally:
                conn.close()
        elif sql_url and sql_token:
            batch: list[tuple[str, list[Any]]] = []
            for rec in records:
                batch.extend(build_upsert_statements(rec))
                written += 1
                if len(batch) >= 50:
                    execute_libsql_batch(sql_url, sql_token, batch)
                    batch.clear()
            if batch:
                execute_libsql_batch(sql_url, sql_token, batch)
                batch.clear()
            # Keep every hold for a given hash in one remote transaction so a
            # conflict or capacity failure rolls back the entire hash atomically.
            for group in hold_groups.values():
                hash_stmts = [stmt for stmts in group for stmt in stmts]
                if batch and len(batch) + len(hash_stmts) > 50:
                    execute_libsql_batch(sql_url, sql_token, batch)
                    batch.clear()
                batch.extend(hash_stmts)
                holds_written += len(group)
                if len(batch) >= 50:
                    execute_libsql_batch(sql_url, sql_token, batch)
                    batch.clear()
            if batch:
                execute_libsql_batch(sql_url, sql_token, batch)
        else:
            raise ValueError("Specify --sqlite-path or --sql-url (with BLOSSOM_SQL_TOKEN) unless --dry-run")

    summary: dict[str, int] = {"transformed": len(records), "written": written, "skipped": skipped}
    if quarantine_holds:
        summary["quarantine_holds"] = len(quarantine_holds)
        summary["quarantine_holds_written"] = holds_written
    return summary


def unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key in KV backup")
    return result


def read_kv_backup(path: Path, *, quarantine_only: bool) -> tuple[
    list[tuple[str, dict[str, Any]]], set[str], dict[str, list[str]], list[tuple[str, str, int, bool]]
]:
    """Read a flat KV map or the envelope emitted by scripts/backup_kv_store.py."""
    raw = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_json_object)
    if not isinstance(raw, dict):
        raise ValueError("expected a KV backup object")
    if "data" in raw and not any(
        k.startswith(("blob:", "refs:", "tombstone:", "quarantine:v1:", "audio_map:", "audio_refs:"))
        for k in raw
    ):
        data = raw["data"]
        if not isinstance(data, dict) or raw.get("count", len(data)) != len(data):
            raise ValueError("incomplete KV backup")
        raw = data

    blobs: dict[str, dict[str, Any]] = {}
    seen_blobs: set[str] = set()
    seen_quarantine: set[str] = set()
    refs: dict[str, list[str]] = {}
    tombstones: set[str] = set()
    holds: list[tuple[str, str, int, bool]] = []
    for key, value in raw.items():
        if key.startswith("quarantine:v1:"):
            if not isinstance(value, dict):
                raise ValueError("invalid quarantine state")
            qh = key[len("quarantine:v1:"):].strip().lower()
            if qh in seen_quarantine:
                raise ValueError("duplicate normalized quarantine hash in KV backup")
            seen_quarantine.add(qh)
            holds.extend(extract_quarantine_holds(key, value))
            continue
        if not quarantine_only and key.startswith(("audio_map:", "audio_refs:")):
            raise ValueError(DERIVED_AUDIO_ERROR)
        kind, _, suffix = key.partition(":")
        if quarantine_only or kind not in ("blob", "refs", "tombstone"):
            continue
        h = suffix.strip().lower()
        if not HASH_RE.fullmatch(h):
            raise ValueError(f"invalid {kind} hash key")
        if kind == "tombstone":
            tombstones.add(h)
        elif kind == "refs":
            refs.setdefault(h, []).extend(parse_owner_refs(value))
        else:
            # A null fence still reserves the hash against stale aliases.
            if h in seen_blobs:
                raise ValueError("duplicate normalized blob hash in KV backup")
            seen_blobs.add(h)
            if value is None:
                continue
            if not isinstance(value, dict):
                raise ValueError("invalid blob metadata")
            blobs[h] = value

    # A deleted hash may no longer have a blob entry. Preserve its hold
    # and any remaining references through the same transform as live rows.
    for h in sorted(tombstones):
        blobs.setdefault(h, {"status": "deleted"})
    return [(f"blob:{h}", meta) for h, meta in blobs.items()], tombstones, refs, holds


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Migrate Fastly blossom_metadata KV into Bunny SQL.")
    parser.add_argument("--from-backup", type=Path, help="Local JSON map of KV key -> JSON object")
    parser.add_argument("--kv-store-id", help="Fastly KV store ID (reads FASTLY_API_TOKEN from env)")
    parser.add_argument("--max-pages", type=int, default=0, help="Max Fastly KV list pages (0 = full scan)")
    parser.add_argument(
        "--allow-truncated",
        action="store_true",
        help="Allow stopping early when --max-pages is reached (requires --dry-run)",
    )
    parser.add_argument("--page-size", type=int, default=100, help="Fastly KV keys per page")
    parser.add_argument("--quarantine-only", action="store_true", help="Migrate only quarantine:v1:* holds (skip blob:* scan)")
    parser.add_argument("--sqlite-path", type=Path, help="Target local SQLite database path")
    parser.add_argument("--sql-url", help="Target libSQL/Bunny DB HTTPS/libsql URL")
    parser.add_argument("--dry-run", action="store_true", help="Transform and validate without writing")
    args = parser.parse_args(argv)

    if args.allow_truncated and not args.dry_run:
        raise ValueError(
            "--allow-truncated is only supported with --dry-run; "
            "writing a truncated sample can omit co-owners, tombstones, or quarantine holds"
        )

    entries: list[tuple[str, dict[str, Any]]] = []
    tombstones: set[str] = set()
    refs_by_hash: dict[str, list[str]] = {}
    quarantine_holds: list[tuple[str, str, int, bool]] = []
    if args.from_backup:
        entries, tombstones, refs_by_hash, quarantine_holds = read_kv_backup(
            args.from_backup, quarantine_only=args.quarantine_only
        )
    elif args.kv_store_id:
        token = os.environ.get("FASTLY_API_TOKEN", "").strip()
        if not token:
            print("FASTLY_API_TOKEN environment variable required", file=sys.stderr)
            return 2
        quarantine_holds = fetch_fastly_kv_quarantine_holds(
            args.kv_store_id,
            token,
            max_pages=args.max_pages,
            page_size=args.page_size,
            allow_truncated=args.allow_truncated,
        )
        if not args.quarantine_only:
            assert_no_fastly_derived_audio(
                args.kv_store_id,
                token,
                page_size=args.page_size,
            )
            tombstones = fetch_fastly_kv_tombstones(
                args.kv_store_id,
                token,
                max_pages=args.max_pages,
                page_size=args.page_size,
                allow_truncated=args.allow_truncated,
            )
            refs_by_hash = fetch_fastly_kv_refs(
                args.kv_store_id,
                token,
                max_pages=args.max_pages,
                page_size=args.page_size,
                allow_truncated=args.allow_truncated,
            )
            entries = fetch_fastly_kv_entries(
                args.kv_store_id,
                token,
                max_pages=args.max_pages,
                page_size=args.page_size,
                allow_truncated=args.allow_truncated,
            )
    else:
        parser.error("Provide --from-backup or --kv-store-id")

    verify_unmatched_ref: Callable[[str], bool] | None = None
    if args.kv_store_id and not args.quarantine_only and args.max_pages > 0 and args.allow_truncated:
        verify_unmatched_ref = lambda h: fastly_kv_has_blob_or_tombstone(args.kv_store_id, token, h)

    sql_token = os.environ.get("BLOSSOM_SQL_TOKEN", "").strip() or os.environ.get("SQL_TOKEN", "").strip()
    summary = migrate_entries(
        entries,
        tombstones=tombstones,
        refs_by_hash=refs_by_hash,
        quarantine_holds=quarantine_holds,
        verify_unmatched_ref=verify_unmatched_ref,
        sqlite_path=args.sqlite_path,
        sql_url=args.sql_url,
        sql_token=sql_token or None,
        dry_run=args.dry_run,
    )
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
