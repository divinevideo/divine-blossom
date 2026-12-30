#!/usr/bin/env python3
"""Bounded, restartable approved-video mirror. Nothing runs until explicitly invoked.

GCS remains authoritative. Fastly writes are limited to readiness, owned copy
gates and generation-matched demand acknowledgement; source objects and B2
versions are never deleted. See
docs/runbooks/b2-original-sync.md.
"""
import argparse
import base64
from collections import Counter
from contextlib import ExitStack
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

HEX = re.compile(r"[0-9a-f]{64}\Z")
MIB = 1024 * 1024
DEMAND_PREFIX = "b2-demand:v1:"
CLAIM_FAILURES = frozenset({
    "add_http", "add_transport", "add_response_invalid",
    "confirm_http", "confirm_transport", "confirm_response_invalid",
    "confirm_absent", "confirm_wrong_owner", "confirm_erasing", "confirm_other",
})

VALIDATION_FAILURES = frozenset({
    "source_length", "source_checksum", "destination_version",
    "destination_length", "destination_checksum",
    "readiness_identity", "readiness_publication",
})

CONTROL_OPERATIONS = frozenset({
    "demand_list", "demand_snapshot", "demand_ack", "demand_state", "readiness_read",
})
CONTROL_VALIDATIONS = frozenset({
    "response_too_large", "json_duplicate", "generation_missing",
    "generation_invalid", "list_invalid", "cursor_invalid",
})
CONTROL_FAILURES = CONTROL_VALIDATIONS | frozenset({
    "http_400", "http_401", "http_403", "http_404", "http_409", "http_412",
    "http_429", "http_5xx", "http_other", "timeout", "dns", "tls", "transport",
    "json_invalid", "response_invalid", "state_error", "other",
})
CONTROL_DIAGNOSTIC_COUNTERS = frozenset(
    "failure_control_" + operation + "_" + kind
    for operation in CONTROL_OPERATIONS for kind in CONTROL_FAILURES)

DESTINATION_UPLOAD_UNCOMMITTED_FAILURES = frozenset({
    "http_400", "http_401", "http_403", "http_408", "http_429", "http_5xx", "http_other",
    "connect_timeout", "dns", "tls", "transport",
})
DESTINATION_UPLOAD_FAILURES = DESTINATION_UPLOAD_UNCOMMITTED_FAILURES | frozenset({
    "read_timeout", "other",
})
DESTINATION_UPLOAD_DIAGNOSTIC_COUNTERS = frozenset(
    "failure_destination_upload_" + kind for kind in DESTINATION_UPLOAD_FAILURES)


def _exception_chain(error):
    chain, seen, current = [], set(), error
    while isinstance(current, BaseException) and id(current) not in seen:
        seen.add(id(current))
        chain.append(current)
        next_error = None
        kwargs = getattr(current, "kwargs", None)
        if isinstance(kwargs, dict) and isinstance(kwargs.get("error"), BaseException):
            next_error = kwargs["error"]
        elif isinstance(getattr(current, "reason", None), BaseException):
            next_error = current.reason
        elif isinstance(current.__cause__, BaseException):
            next_error = current.__cause__
        elif current.args and isinstance(current.args[0], BaseException):
            next_error = current.args[0]
        current = next_error
    return chain


def destination_upload_failure(error):
    """Classify a single-attempt S3 PutObject failure as (kind, definitively_uncommitted).

    Uses only structured exception types and HTTP status codes; never formats
    SDK exception strings, URLs, headers or hashes.
    """
    try:
        from botocore import exceptions as botocore_exceptions
    except ImportError:
        botocore_exceptions = None
    try:
        from urllib3 import exceptions as urllib3_exceptions
    except ImportError:
        urllib3_exceptions = None

    if botocore_exceptions is not None and isinstance(error, botocore_exceptions.ClientError):
        response = getattr(error, "response", None)
        meta = response.get("ResponseMetadata") if isinstance(response, dict) else None
        status = meta.get("HTTPStatusCode") if isinstance(meta, dict) else None
        if type(status) is int and 400 <= status <= 599:
            if status in (400, 401, 403, 408, 429):
                return "http_" + str(status), True
            if 500 <= status <= 599:
                # Gateway 502/504 can occur after an upstream PUT was forwarded
                # without a timely/valid upstream reply, so commit is unknown.
                return "http_5xx", status not in (502, 504)
            return "http_other", True
        return "http_other", False

    chain = _exception_chain(error)
    u3_name_res = getattr(urllib3_exceptions, "NameResolutionError", None)
    u3_conn_timeout = getattr(urllib3_exceptions, "ConnectTimeoutError", None)
    u3_new_conn = getattr(urllib3_exceptions, "NewConnectionError", None)
    u3_ssl = getattr(urllib3_exceptions, "SSLError", None)
    u3_read_timeout = getattr(urllib3_exceptions, "ReadTimeoutError", None)
    u3_http = getattr(urllib3_exceptions, "HTTPError", None)

    if any(isinstance(e, socket.gaierror)
           or (u3_name_res is not None and isinstance(e, u3_name_res))
           for e in chain):
        return "dns", True

    if (botocore_exceptions is not None and isinstance(error, botocore_exceptions.ConnectTimeoutError)) or any(
            u3_conn_timeout is not None
            and isinstance(e, u3_conn_timeout)
            and (u3_new_conn is None or not isinstance(e, u3_new_conn))
            for e in chain):
        return "connect_timeout", True

    if (botocore_exceptions is not None and isinstance(error, botocore_exceptions.EndpointConnectionError)) or any(
            isinstance(e, ConnectionRefusedError)
            or (u3_new_conn is not None and isinstance(e, u3_new_conn))
            for e in chain):
        return "transport", True

    if ((botocore_exceptions is not None and isinstance(error, botocore_exceptions.SSLError))
            or any(isinstance(e, ssl.SSLError)
                   or (u3_ssl is not None and isinstance(e, u3_ssl))
                   for e in chain)):
        pre_send_tls = any(isinstance(e, ssl.SSLCertVerificationError) for e in chain)
        return "tls", pre_send_tls

    if ((botocore_exceptions is not None and isinstance(error, botocore_exceptions.ReadTimeoutError))
            or any(isinstance(e, TimeoutError)
                   or (u3_read_timeout is not None and isinstance(e, u3_read_timeout))
                   for e in chain)):
        return "read_timeout", False

    transport_types = [OSError, http.client.HTTPException]
    if botocore_exceptions is not None:
        transport_types.extend([
            botocore_exceptions.ConnectionClosedError,
            botocore_exceptions.IncompleteReadError,
            botocore_exceptions.ResponseStreamingError,
            botocore_exceptions.HTTPClientError,
            botocore_exceptions.ConnectionError,
        ])
    if u3_http is not None:
        transport_types.append(u3_http)
    if any(isinstance(e, tuple(transport_types)) for e in chain):
        return "transport", False

    return "other", False


def control_validation_error(kind, message):
    error = ValueError(message)
    error._b2_control_kind = kind
    return error


def control_failure(error):
    """Return a finite label without formatting provider errors, values or URLs."""
    if isinstance(error, (ControlAPIError, urllib.error.HTTPError)):
        status = error.status if isinstance(error, ControlAPIError) else error.code
        if type(status) is int:
            if status in (400, 401, 403, 404, 409, 412, 429):
                return "http_" + str(status)
            if 500 <= status <= 599:
                return "http_5xx"
        return "http_other"
    reason = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(reason, TimeoutError):
        return "timeout"
    if isinstance(reason, socket.gaierror):
        return "dns"
    if isinstance(reason, ssl.SSLError):
        return "tls"
    if isinstance(error, (OSError, http.client.HTTPException)):
        return "transport"
    if isinstance(error, sqlite3.Error):
        return "state_error"
    if isinstance(error, json.JSONDecodeError):
        return "json_invalid"
    if isinstance(error, ValueError):
        kind = getattr(error, "_b2_control_kind", None)
        return kind if isinstance(kind, str) and kind in CONTROL_VALIDATIONS else "response_invalid"
    return "other"


def validation_error(kind, message):
    """Keep the existing ValueError while attaching a fixed diagnostic label."""
    error = ValueError(message)
    error._b2_validation_kind = kind
    return error


def confirm_readback(read):
    """Confirm an acknowledged write with at most 30 reads in one 30s window.

    `read(timeout)` must distinguish HTTP 404 (None) from present malformed
    values. Socket timeouts cannot guarantee total transport wall time; check
    the monotonic deadline before scheduling and after every returned read.
    """
    deadline = time.monotonic() + 30.0
    for attempt in range(30):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("KV confirmation deadline expired")
        if attempt:
            time.sleep(min(1.0, remaining))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("KV confirmation deadline expired")
        observed = read(min(1.0, remaining))
        if time.monotonic() >= deadline:
            raise TimeoutError("KV confirmation deadline expired")
        if observed is not None:
            return observed
    return None


def valid_generation(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9]+", value) and 0 < int(value) < 2 ** 64


def valid_hint(key, value):
    if not isinstance(value, dict) or type(value.get("version")) is not int or value["version"] != 1:
        return False
    fields = {"version", "sha256", "reason"}
    if value.get("reason") == "missing_version":
        fields.add("observed_destination_version_id")
        version = value.get("observed_destination_version_id")
        if not isinstance(version, str) or not 1 <= len(version) <= 1024:
            return False
    elif value.get("reason") != "missing_readiness":
        return False
    return set(value) == fields and value.get("sha256") == key and HEX.fullmatch(key) is not None


def readiness_identity_matches(record, key, info, source, destination):
    return (isinstance(record, dict) and type(record.get("version")) is int and record["version"] == 1
            and record.get("sha256") == record.get("verified_sha256") == record.get("key") == key
            and record.get("bucket") == destination and record.get("source_bucket") == source
            and isinstance(record.get("source_generation"), str)
            and re.fullmatch(r"[1-9][0-9]{0,29}", record["source_generation"]) is not None
            and type(record.get("size")) is int and record["size"] == info["size"]
            and type(record.get("verified_at")) is int and record["verified_at"] > 0
            and isinstance(record.get("destination_version_id"), str)
            and 1 <= len(record["destination_version_id"]) <= 1024)


class Budget:
    def __init__(self, limit):
        self.limit, self.used = limit, 0

    @property
    def remaining(self):
        return self.limit - self.used

    def spend(self, size):
        if size < 0 or size > self.remaining:
            raise ValueError("transfer budget exhausted")
        self.used += size


def quarantine_allows_copy(record):
    """Match the independent review-hold schema; malformed state fails closed."""
    if record is None:
        return True
    if (not isinstance(record, dict) or set(record) != {"version", "holds"}
            or type(record["version"]) is not int or record["version"] != 1
            or not isinstance(record["holds"], dict) or len(record["holds"]) > 128):
        return False
    for hold_id, hold in record["holds"].items():
        if (not isinstance(hold_id, str) or not re.fullmatch(r"[A-Za-z0-9:_-]{1,128}", hold_id)
                or not isinstance(hold, dict) or set(hold) != {"version", "active"}
                or type(hold["version"]) is not int or not 0 < hold["version"] <= 9007199254740991
                or type(hold["active"]) is not bool or hold["active"]):
            return False
    return True


def released_parent_gate(record):
    if (not isinstance(record, dict) or set(record) != {"state", "version", "settled_attempt_id", "released_from_generation"}
            or record["state"] != "released" or type(record["version"]) is not int or record["version"] != 1):
        return False
    attempt, generation = record["settled_attempt_id"], record["released_from_generation"]
    return (isinstance(attempt, str) and 1 <= len(attempt) <= 128
            and all(33 <= ord(c) <= 126 for c in attempt)
            and valid_generation(generation) and str(int(generation)) == generation)


def parent_gate_available(kv, record):
    # Old runner mode deliberately stays pending on sentinels. Root must drain
    # legacy delete writers and verify compatible consumers before opting in.
    return record is None or (getattr(kv, "released_parent_gates", False) and released_parent_gate(record))


def approved_metadata(kv, key):
    """Uncached authoritative policy; errors propagate and cannot grant readiness."""
    meta = kv.get("blob:" + key)
    if not isinstance(meta, dict) or meta.get("sha256") != key:
        return None
    if meta.get("status") not in ("active", "pending") or not str(meta.get("type", "")).startswith("video/"):
        return None
    if meta.get("owner_private"):  # The owner hid it from everyone else.
        return None
    if not quarantine_allows_copy(kv.get("quarantine:v1:" + key)):
        return None
    owner = meta.get("owner")
    if not isinstance(owner, str) or not HEX.fullmatch(owner.lower()):
        return None
    if kv.get("tombstone:" + key) is not None:
        return None
    refs = kv.get("refs:" + key)
    if refs is None:
        refs = []
    if not isinstance(refs, list) or len(refs) > 1000:
        return None
    for uploader in [owner, *refs]:
        if not isinstance(uploader, str) or not HEX.fullmatch(uploader.lower()):
            return None
        if kv.get("vanish_in_progress:v1:" + uploader.lower()) is not None:
            return None
    return meta


def demand_policy(kv, key):
    """Distinguish reconsiderable approval from terminal revocation; never grant on error."""
    meta = kv.get("blob:" + key)
    if kv.get("tombstone:" + key) is not None:
        return "terminal"
    if not isinstance(meta, dict) or meta.get("sha256") != key:
        return "deferred"
    if meta.get("status") in ("restricted", "age_restricted", "banned", "deleted") or meta.get("owner_private"):
        return "terminal"
    mime = meta.get("type")
    if isinstance(mime, str) and "/" in mime and not mime.startswith("video/"):
        return "terminal"
    refs = kv.get("refs:" + key)
    refs = [] if refs is None else refs
    owner = meta.get("owner")
    if not isinstance(refs, list) or len(refs) > 1000:
        return "deferred"
    for uploader in [owner, *refs]:
        if not isinstance(uploader, str) or not HEX.fullmatch(uploader.lower()):
            return "deferred"
        if kv.get("vanish_in_progress:v1:" + uploader.lower()) is not None:
            return "terminal"
    return "deferred"


class State:
    """SQLite schedule and fsynced partial objects; keep this directory across runs."""
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.directory / "state.sqlite3")
        self.journal_failed = False
        try:
            self.db.execute("PRAGMA synchronous=FULL")
            self.initialize()
        except BaseException:
            self.db.close()
            raise

    def initialize(self):
        self.db.execute("CREATE TABLE IF NOT EXISTS objects (hash TEXT PRIMARY KEY, generation TEXT, size INTEGER, checked INTEGER DEFAULT 0, ready TEXT)")
        self.db.execute("CREATE INDEX IF NOT EXISTS objects_checked ON objects(checked,hash)")
        self.db.execute("CREATE TABLE IF NOT EXISTS upload_queue (hash TEXT PRIMARY KEY, generation TEXT NOT NULL, available_at INTEGER NOT NULL DEFAULT 0)")
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(upload_queue)")}
        if "created_at" not in columns:
            self.db.execute("ALTER TABLE upload_queue ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0")
        self.db.execute("UPDATE upload_queue SET created_at=? WHERE created_at=0", (int(time.time()),))
        self.db.execute("UPDATE upload_queue SET available_at=? WHERE available_at=0",(int(time.time()),))
        self.db.execute("CREATE INDEX IF NOT EXISTS uploads_due ON upload_queue(available_at,hash)")
        self.db.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS demand_queue (hash TEXT PRIMARY KEY, hint TEXT NOT NULL, available_at INTEGER NOT NULL, created_at INTEGER NOT NULL)")
        self.db.execute("CREATE INDEX IF NOT EXISTS demand_due ON demand_queue(available_at,hash)")
        self.db.execute("CREATE TABLE IF NOT EXISTS gate_backoff (hash TEXT PRIMARY KEY, available_at INTEGER NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS object_age (hash TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, checked_at INTEGER NOT NULL)")
        if not self.db.execute("SELECT 1 FROM settings WHERE key='object_age_migrated'").fetchone():
            self.db.execute("INSERT OR IGNORE INTO object_age SELECT hash,?,? FROM objects", (int(time.time()), int(time.time())))
            self.db.execute("INSERT INTO settings VALUES ('object_age_migrated','true')")
        self.db.commit()
        self.db.execute("CREATE TABLE IF NOT EXISTS attempt_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, attempt_id TEXT NOT NULL, hash TEXT NOT NULL, phase TEXT NOT NULL, payload TEXT NOT NULL, recorded_at INTEGER NOT NULL)")
        if [r[1] for r in self.db.execute("PRAGMA table_info(attempt_events)")] != ["sequence", "attempt_id", "hash", "phase", "payload", "recorded_at"]:
            raise ValueError("incompatible attempt journal")
        self.db.execute("CREATE INDEX IF NOT EXISTS attempt_identity ON attempt_events(attempt_id,sequence)")
        for action in ("UPDATE", "DELETE"):
            self.db.execute(f"CREATE TRIGGER IF NOT EXISTS attempt_no_{action.lower()} BEFORE {action} ON attempt_events BEGIN SELECT RAISE(ABORT,'attempt evidence is append-only'); END")
        self.db.commit()
        self.sync_directory()

    def sync_directory(self):
        descriptor = os.open(self.directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def begin_attempt(self, key, attempt, source, destination, generation, size):
        binding = self.setting("identity")
        self.attempt_event(key, attempt, "attempt_started", {
            "source_bucket": source, "destination_bucket": destination,
            "source_generation": generation, "size": size,
            "binding": json.loads(binding) if binding is not None else None})

    def attempt_event(self, key, attempt, phase, payload):
        """Evidence only: no journal entry grants ownership or permits replay."""
        if self.journal_failed:
            raise RuntimeError("attempt journal unavailable")
        fields = {
            "attempt_started": {"source_bucket", "destination_bucket", "source_generation", "size", "binding"},
            "claim_intent": set(), "claim_ack": {"accepted"},
            "claim_confirmed": {"gate_generation"},
            "destination_put_intent": set(),
            "destination_put_returned": {"destination_version_id"},
            "destination_put_rejected": {"kind"},
            "destination_verified": {"destination_version_id"},
            "readiness_put_intent": {"record"}, "readiness_put_ack": set(),
            "readiness_confirmed": {"record", "kv_generation"},
            "readiness_delete_intent": {"kv_generation"},
            "readiness_delete_returned": {"deleted"},
            "release_intent": set(),
            "release_send": {"gate_generation", "mode"},
            "release_ack": {"gate_generation", "mode"},
        }
        if (not HEX.fullmatch(key) or not isinstance(attempt, str)
                or str(uuid.UUID(attempt)) != attempt or phase not in fields
                or not isinstance(payload, dict) or set(payload) != fields[phase]):
            raise ValueError("invalid attempt evidence")
        for name, value in payload.items():
            if name == "binding" and value is not None and (
                    not isinstance(value, dict) or set(value) != {"source", "destination", "bucket_id", "kv_store"}
                    or any(not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,255}", v) for v in value.values())
                    or value["source"] != payload["source_bucket"] or value["destination"] != payload["destination_bucket"]):
                raise ValueError("invalid evidence binding")
            if name.endswith("generation") and value is not None and not valid_generation(value):
                raise ValueError("invalid evidence generation")
            if name in {"gate_generation", "kv_generation"} and value is None:
                raise ValueError("missing evidence generation")
            if name in {"source_bucket", "destination_bucket"} and value is not None and (
                    not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,255}", value)):
                raise ValueError("invalid evidence mapping")
            if name == "size" and value is not None and (type(value) is not int or value <= 0):
                raise ValueError("invalid evidence size")
            if name in {"accepted", "deleted"} and type(value) is not bool:
                raise ValueError("invalid evidence outcome")
            if name == "mode" and value not in {"delete", "released"}:
                raise ValueError("invalid evidence release mode")
            if name == "destination_version_id" and (not isinstance(value, str) or not 1 <= len(value) <= 1024 or value == "null"):
                raise ValueError("invalid evidence version")
            if name == "kind" and (not isinstance(value, str) or value not in DESTINATION_UPLOAD_UNCOMMITTED_FAILURES):
                raise ValueError("invalid destination upload failure kind")
            if name == "record" and (not isinstance(value, dict) or set(value) != {
                    "version", "sha256", "verified_sha256", "source_bucket", "source_generation",
                    "bucket", "key", "size", "destination_version_id", "verified_at"}
                    or not readiness_identity_matches(value, key, {"size": value.get("size")}, value.get("source_bucket"), value.get("bucket"))):
                raise ValueError("invalid readiness evidence")
        try:
            started = self.db.execute("SELECT hash,payload FROM attempt_events WHERE attempt_id=? ORDER BY sequence LIMIT 1", (attempt,)).fetchone()
        except BaseException:
            self.journal_failed = True
            raise
        if (phase == "attempt_started" and started is not None) or (
                phase != "attempt_started" and (started is None or started[0] != key)):
            raise ValueError("attempt identity not established")
        if "record" in payload:
            pinned = json.loads(started[1])
            record = payload["record"]
            if (record["source_bucket"] != pinned["source_bucket"] or record["bucket"] != pinned["destination_bucket"]
                    or record["source_generation"] != pinned["source_generation"] or record["size"] != pinned["size"]):
                raise ValueError("readiness evidence changed pinned inputs")
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        if len(encoded.encode()) > 8192:
            raise ValueError("attempt evidence too large")
        try:
            if self.db.execute("PRAGMA synchronous").fetchone()[0] != 2:
                raise RuntimeError("attempt durability changed")
            with self.db:
                self.db.execute("INSERT INTO attempt_events(attempt_id,hash,phase,payload,recorded_at) VALUES (?,?,?,?,?)",
                                (attempt, key, phase, encoded, int(time.time())))
            self.sync_directory()
        except BaseException:
            self.journal_failed = True
            raise

    def close(self):
        self.db.close()

    def spool(self, key):
        if not HEX.fullmatch(key):
            raise ValueError("invalid object key")
        return self.directory / (key + ".part")

    def setting(self, key):
        row = self.db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def set_setting(self, key, value):
        self.db.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, value))
        self.db.commit()

    def bind(self, identity):
        encoded = json.dumps(identity, sort_keys=True)
        old = self.setting("identity")
        if old is not None and old != encoded:
            raise ValueError("state directory belongs to another source/destination/store")
        self.set_setting("identity", encoded)

    def remember(self, key):
        self.db.execute("INSERT OR IGNORE INTO objects(hash) VALUES (?)", (key,))
        self.db.execute("INSERT OR IGNORE INTO object_age VALUES (?,?,?)", (key, int(time.time()), 0))
        self.db.commit()

    def queue_upload(self, key, generation, now=None):
        if not HEX.fullmatch(key) or not re.fullmatch(r"[1-9][0-9]{0,29}", generation):
            raise ValueError("invalid upload notification identity")
        due = int(time.time()) if now is None else now
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO objects(hash) VALUES (?)", (key,))
            old = self.db.execute("SELECT generation FROM upload_queue WHERE hash=?", (key,)).fetchone()
            if old is None:
                self.db.execute("INSERT INTO upload_queue(hash,generation,available_at,created_at) VALUES (?,?,?,?)", (key,generation,due,due))
            elif int(generation) > int(old[0]):
                self.db.execute("UPDATE upload_queue SET generation=?,available_at=?,created_at=? WHERE hash=?", (generation,due,due,key))

    def queued_uploads(self, limit, now=None):
        return self.db.execute("SELECT hash,generation FROM upload_queue WHERE available_at<=? ORDER BY available_at,hash LIMIT ?",
                               (int(time.time()) if now is None else now,limit)).fetchall()

    def queue_demand(self, key, hint, cap=10000, now=None):
        if not valid_hint(key, hint):
            raise ValueError("invalid demand hint")
        due = int(time.time()) if now is None else now
        with self.db:
            if self.db.execute("SELECT 1 FROM demand_queue WHERE hash=?", (key,)).fetchone():
                return True
            if self.db.execute("SELECT COUNT(*) FROM demand_queue").fetchone()[0] >= cap:
                return False
            self.db.execute("INSERT OR IGNORE INTO objects(hash) VALUES (?)", (key,))
            self.db.execute("INSERT INTO demand_queue VALUES (?,?,?,?)", (key, json.dumps(hint), due, due))
        return True

    def queued_demands(self, limit, now=None):
        return [row[0] for row in self.db.execute(
            "SELECT hash FROM demand_queue WHERE available_at<=? ORDER BY available_at,hash LIMIT ?",
            (int(time.time()) if now is None else now, limit))]

    def defer_demand(self, key, now=None, *, locked=False):
        # A closed gate needs operator reconciliation. Keep it queued, but
        # spend fewer of the minute job's limited slots rechecking it.
        delay = 3600 if locked else 300
        with self.db:
            self.db.execute("UPDATE demand_queue SET available_at=? WHERE hash=?",
                            ((int(time.time()) if now is None else now) + delay, key))

    def finish_demand(self, key):
        with self.db:
            self.db.execute("DELETE FROM demand_queue WHERE hash=?", (key,))

    def defer_gate(self, key):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO gate_backoff VALUES (?,?)", (key, int(time.time()) + 300))

    def gate_deferred(self, key):
        return self.db.execute("SELECT 1 FROM gate_backoff WHERE hash=? AND available_at>?",
                               (key, int(time.time()))).fetchone() is not None

    def gate_observed(self, key):
        # Positive observations bound spool admission probes across timer passes.
        # Only a fresh per-hash gate read can clear this scheduling cache; it is
        # never permission to mutate/read an object without its own policy gate.
        return self.db.execute("SELECT 1 FROM gate_backoff WHERE hash=?", (key,)).fetchone() is not None

    def clear_gate_backoff(self, key):
        with self.db:
            self.db.execute("DELETE FROM gate_backoff WHERE hash=?", (key,))

    def defer_upload(self, key, generation, now=None):
        with self.db:
            self.db.execute("UPDATE upload_queue SET available_at=? WHERE hash=? AND generation=?",
                            ((int(time.time()) if now is None else now)+300,key,generation))

    def finish_upload(self, key, generation):
        with self.db:
            self.db.execute("DELETE FROM upload_queue WHERE hash=? AND generation=?", (key,generation))

    def row(self, key):
        self.remember(key)
        return self.db.execute("SELECT generation,size,ready FROM objects WHERE hash=?", (key,)).fetchone()

    def reset(self, key, info=None):
        self.spool(key).unlink(missing_ok=True)
        self.db.execute("UPDATE objects SET generation=?,size=?,ready=NULL WHERE hash=?",
                        (info["generation"] if info else None, info["size"] if info else None, key))
        self.db.commit()

    def ready(self, key, record):
        self.db.execute("UPDATE objects SET ready=? WHERE hash=?", (json.dumps(record), key))
        self.db.commit()
        self.spool(key).unlink(missing_ok=True)

    def checked(self, key):
        # Monotonic across process restarts, including clock changes.
        sequence = int(self.setting("sequence") or 0) + 1
        self.set_setting("sequence", str(sequence))
        self.db.execute("UPDATE objects SET checked=? WHERE hash=?", (sequence, key))
        self.db.execute("UPDATE object_age SET checked_at=? WHERE hash=?", (int(time.time()), key))
        self.db.commit()


class Worker:
    def __init__(self, source, destination, kv, state, *, max_object_bytes, chunk_bytes, max_spool_bytes,
                 demand_scratch_dir=None):
        self.source, self.destination, self.kv, self.state = source, destination, kv, state
        self.demand_scratch_dir = demand_scratch_dir
        self.max_object_bytes = max_object_bytes
        self.chunk_bytes, self.max_spool_bytes = chunk_bytes, max_spool_bytes
        self.metrics = Counter()
        self.failure_stage = None
        self.failure_detail = None
        self.control_failure_kind = None
        self.destination_upload_failure_kind = None
        if hasattr(kv, "attempt_journal"):
            kv.attempt_journal = state.attempt_event

    def claim_copy(self, key, attempt):
        row = self.state.db.execute("SELECT generation,size FROM objects WHERE hash=?", (key,)).fetchone()
        generation, size = row if row is not None else (None, None)
        self.state.begin_attempt(key, attempt, getattr(self.source, "bucket", None),
                                 getattr(self.destination, "bucket", None), generation, size)
        self.state.attempt_event(key, attempt, "claim_intent", {})
        return self.observe("gate_claim", self.kv.claim_copy, key, attempt)

    def release_copy(self, key, attempt):
        self.state.attempt_event(key, attempt, "release_intent", {})
        return self.observe("gate_release", self.kv.release_copy, key, attempt)

    def delete_readiness(self, key, attempt, generation):
        self.state.attempt_event(key, attempt, "readiness_delete_intent", {"kv_generation": generation})
        deleted = self.observe("readiness_delete", self.kv.delete_if_generation, "b2-ready:" + key, generation)
        self.state.attempt_event(key, attempt, "readiness_delete_returned", {"deleted": deleted})
        return deleted

    def observe(self, stage, operation, *args, **kwargs):
        """Remember only a fixed call-site label, never SDK diagnostics or keys."""
        try:
            return operation(*args, **kwargs)
        except Exception as error:
            # A gate-release failure must not hide the earlier transfer failure.
            if self.failure_stage is None:
                self.failure_stage = stage
                if stage == "readiness_read":
                    self.control_failure_kind = control_failure(error)
                elif stage == "destination_upload":
                    self.destination_upload_failure_kind = destination_upload_failure(error)[0]
                detail = getattr(self.kv, "claim_failure", None)
                if stage == "gate_claim" and isinstance(detail, str) and detail in CLAIM_FAILURES:
                    self.failure_detail = detail
            raise

    def invalidate(self, key, info=None, *, observed, allowed=lambda: True, attempt=None):
        """Invalidate the observed record under the shared gate, never 'delete latest'."""
        if observed is None and attempt is None:
            # Local cleanup cannot invalidate a concurrent remote publication.
            if not allowed():
                return False
            self.state.reset(key, info)
            return True
        owned = attempt is not None
        attempt = attempt or str(uuid.uuid4())
        if not owned and not self.claim_copy(key, attempt):
            self.state.defer_gate(key)
            return False
        try:
            if (self.observe("policy_or_gate_read", self.kv.get, "b2-sync:v1:" + key) != {"state": "copying", "attempt_id": attempt}
                    or self.observe("readiness_read", self.kv.snapshot, "b2-ready:" + key) != observed or not allowed()):
                return False
            if observed is not None and not self.delete_readiness(key, attempt, observed[1]):
                return False
            self.state.reset(key, info)
            return True
        finally:
            if not owned:
                self.release_copy(key, attempt)

    def process(self, key, budget, reconcile=False):
        with ExitStack() as staging:
            return self._process(key, budget, reconcile, staging)

    def _process(self, key, budget, reconcile, staging):
        if not HEX.fullmatch(key):
            return "ignored"
        generation, size, ready = self.state.row(key)
        # Observe readiness BEFORE policy/source. A later publication can never
        # become the deletion target of this observer's stale denial/miss.
        observed = self.observe("readiness_read", self.kv.snapshot, "b2-ready:" + key)
        existing_gate = self.observe("policy_or_gate_read", self.kv.get, "b2-sync:v1:" + key)
        if not parent_gate_available(self.kv, existing_gate):
            self.state.defer_gate(key)
            if existing_gate == {"state": "erasing"}:
                self.state.reset(key)
            return "terminal" if existing_gate == {"state": "erasing"} else "locked"
        self.state.clear_gate_backoff(key)
        meta = self.observe("policy_read", approved_metadata, self.kv, key)
        if meta is None:
            invalidated = self.invalidate(key, observed=observed,
                allowed=lambda: self.observe("policy_read", approved_metadata, self.kv, key) is None)
            if not invalidated:
                return "changed"
            return self.observe("policy_read", demand_policy, self.kv, key) if reconcile else "blocked"
        archive = meta.get("archive_storage")
        # An unfinished local download would reserve the only partial-file
        # slot indefinitely after this key becomes ineligible. Keep the queue,
        # remote readiness and append-only attempt evidence intact.
        def discard_partial(result):
            self.state.spool(key).unlink(missing_ok=True)
            return result

        if archive is not None and not isinstance(archive, dict):
            return discard_partial("changed")
        # Archive originals share the canonical upload bucket. A finalize
        # notification or inventory scan alone must never promote one to B2.
        # The same_inputs check under the copy gate rechecks this exact receipt.
        if archive and "provider" in archive:
            if archive["provider"] != "gcs" or archive.get("bucket") != self.source.bucket:
                return discard_partial("changed")
            if not reconcile:
                return discard_partial("ignored")
        info = self.observe("source_head", self.source.head, key)
        same_inputs = lambda: self.observe("policy_read", approved_metadata, self.kv, key) == meta and self.observe("source_head", self.source.head, key) == info
        if info is None:
            return "missing" if self.invalidate(key, observed=observed, allowed=same_inputs) else "changed"
        if archive and archive.get("provider") == "gcs" and archive.get("file_id") != info["generation"]:
            return discard_partial("changed")
        if info["size"] <= 0 or info["size"] > self.max_object_bytes:
            return "oversized" if self.invalidate(key, observed=observed, allowed=same_inputs) else "changed"
        if type(meta.get("size")) is not int or meta["size"] != info["size"]:
            self.invalidate(key, observed=observed, allowed=same_inputs)
            return "changed"
        gate = self.observe("policy_or_gate_read", self.kv.get, "b2-sync:v1:" + key)
        if not parent_gate_available(self.kv, gate):
            return "terminal" if gate == {"state": "erasing"} else "locked"
        missing_version = False
        if reconcile and observed is not None:
            record = observed[0]
            if not readiness_identity_matches(record, key, info, self.source.bucket, self.destination.bucket):
                raise validation_error("readiness_identity", "remote readiness cannot be adopted or repaired")
            present = self.observe("destination_head", self.destination.exists, key, record["destination_version_id"], info["size"])
            missing_version = not present
            if self.observe("policy_read", approved_metadata, self.kv, key) != meta:
                self.invalidate(key, observed=observed,
                    allowed=lambda: self.observe("policy_read", approved_metadata, self.kv, key) is None)
                return self.observe("policy_read", demand_policy, self.kv, key)
            if self.observe("source_head", self.source.head, key) != info or self.observe("readiness_read", self.kv.snapshot, "b2-ready:" + key) != observed:
                return "changed"
            gate = self.observe("policy_or_gate_read", self.kv.get, "b2-sync:v1:" + key)
            if not parent_gate_available(self.kv, gate):
                return "terminal" if gate == {"state": "erasing"} else "locked"
            if present and record["source_generation"] == info["generation"]:
                self.state.reset(key, info)
                self.state.ready(key, record)
                self.metrics["readiness_adopted"] += 1
                return "ready"
        if (generation, size) != (info["generation"], info["size"]):
            # Stage locally first. Readiness removal waits for the owned gate
            # immediately before PUT, for history/upload paths as well as demand.
            self.state.reset(key, info)
            ready = None
        elif not reconcile and ready is not None and observed is not None and observed[0] == json.loads(ready):
            return "ready"
        generation, size = info["generation"], info["size"]
        path = self.state.spool(key)
        offset = path.stat().st_size if path.exists() else 0
        if offset > size:
            path.unlink()
            offset = 0
        if reconcile and self.demand_scratch_dir is not None:
            # The durable spool can be full of uncertain attempts. Keep any
            # valid prefix there until success and fetch only the missing tail.
            # A complete file can be verified and uploaded in place.
            if offset < size:
                if budget.remaining < 3 * size - offset:
                    return "pending"
                scratch = staging.enter_context(tempfile.TemporaryDirectory(dir=self.demand_scratch_dir))
                temporary = Path(scratch) / "original"
                if offset:
                    shutil.copyfile(path, temporary)
                path = temporary
                self.metrics["demand_scratch_staged"] += 1
            # This job has a dedicated one-object workspace. Other durable
            # downloads consume no space in it and are never removed for room.
            parts = []
            spool_bytes = offset
        else:
            parts = list(self.state.directory.glob("*.part"))
            spool_bytes = sum(part.stat().st_size for part in parts)
        others = [part for part in parts if part != path]
        if offset == 0:
            if self.max_spool_bytes - spool_bytes < size:
                return "pending"
            for part in others:
                row = self.state.db.execute("SELECT size FROM objects WHERE hash=?", (part.stem,)).fetchone()
                if row is not None and row[0] is not None and part.stat().st_size >= row[0]:
                    continue  # Complete staged files reserve only their actual bytes.
                if self.state.gate_observed(part.stem):
                    continue
                # A gated hash cannot resume this partial until operator recovery
                # or erasure completes. Do not turn its per-hash exclusion into
                # a global migration halt; still account for its occupied bytes.
                if self.metrics["spool_gate_probes"] >= 16:
                    return "pending"
                self.metrics["spool_gate_probes"] += 1
                if parent_gate_available(self.kv, self.observe("policy_or_gate_read", self.kv.get, "b2-sync:v1:" + part.stem)):
                    return "pending"
                self.state.defer_gate(part.stem)
        if offset > 0 and size - offset > self.max_spool_bytes - spool_bytes:
            # Recover an older overcommitted spool by dropping ONLY this local
            # partial download, before any PUT/gate. Durable work remains queued.
            # This releases space for another partial to finish on this pass.
            path.unlink()
            return "pending"
        while offset < size:
            count = min(self.chunk_bytes, size - offset, budget.remaining,
                        self.max_spool_bytes - spool_bytes)
            if count <= 0:
                return "pending"
            budget.spend(count)
            data = self.observe("source_read", self.source.read, key, generation, offset, count)
            if len(data) != count:
                raise validation_error("source_length", "source range length mismatch")
            with path.open("ab") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            offset += count
            spool_bytes += count
        with path.open("rb") as handle:
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
        if digest != key:
            self.invalidate(key, info, observed=observed, allowed=same_inputs)
            raise validation_error("source_checksum", "source checksum mismatch")
        if budget.remaining < 2 * size:
            return "pending"
        if self.observe("source_head", self.source.head, key) != info:
            self.state.reset(key)
            return "changed"
        if self.observe("policy_read", approved_metadata, self.kv, key) != meta:
            self.invalidate(key, observed=observed,
                allowed=lambda: self.observe("policy_read", approved_metadata, self.kv, key) is None)
            return self.observe("policy_read", demand_policy, self.kv, key) if reconcile else "blocked"
        attempt = str(uuid.uuid4())
        if not self.claim_copy(key, attempt):
            return "locked"
        upload_state = {"uncertain": False}
        try:
            if not same_inputs():
                self.invalidate(key, observed=observed, attempt=attempt,
                    allowed=lambda: self.observe("policy_read", approved_metadata, self.kv, key) is None)
                return self.observe("policy_read", demand_policy, self.kv, key) if reconcile else "blocked"
            if self.observe("readiness_read", self.kv.snapshot, "b2-ready:" + key) != observed:
                return "changed"
            if observed is not None:
                if reconcile:
                    retry_hint = {"version": 1, "sha256": key, "reason": "missing_readiness"}
                    if missing_version:
                        retry_hint.update(reason="missing_version",
                            observed_destination_version_id=observed[0]["destination_version_id"])
                    if not self.state.queue_demand(key, retry_hint):
                        return "pending"
                with self.state.db:
                    self.state.db.execute("UPDATE objects SET generation=?,size=?,ready=NULL WHERE hash=?",
                                          (info["generation"], info["size"], key))
                if not self.delete_readiness(key, attempt, observed[1]):
                    return "changed"
            result = self.transfer(key, budget, path, size, generation, info, meta, upload_state, attempt)
            if reconcile and missing_version and result == "ready":
                self.metrics["repairs_completed"] += 1
            return self.observe("policy_read", demand_policy, self.kv, key) if reconcile and result == "blocked" else result
        finally:
            if not upload_state["uncertain"]:
                self.release_copy(key, attempt)

    def transfer(self, key, budget, path, size, generation, info, meta, upload_state, attempt):
        budget.spend(size)
        upload_state["uncertain"] = True
        self.state.attempt_event(key, attempt, "destination_put_intent", {})
        try:
            version = self.observe("destination_upload", self.destination.upload, key, path, size)
        except Exception as error:
            kind, uncommitted = destination_upload_failure(error)
            if uncommitted:
                self.state.attempt_event(key, attempt, "destination_put_rejected", {"kind": kind})
                upload_state["uncertain"] = False
            raise
        if not isinstance(version, str) or not version or version == "null":
            raise validation_error("destination_version", "destination did not return immutable version")
        self.state.attempt_event(key, attempt, "destination_put_returned", {"destination_version_id": version})
        upload_state["uncertain"] = False
        digest = hashlib.sha256()
        for start in range(0, size, self.chunk_bytes):
            count = min(self.chunk_bytes, size - start)
            budget.spend(count)
            data = self.observe("destination_read", self.destination.read, key, version, start, count, size)
            if len(data) != count:
                raise validation_error("destination_length", "destination range length mismatch")
            digest.update(data)
        if digest.hexdigest() != key:
            self.invalidate(key, info, observed=None, attempt=attempt)
            raise validation_error("destination_checksum", "destination checksum mismatch")
        self.state.attempt_event(key, attempt, "destination_verified", {"destination_version_id": version})
        if self.observe("source_head", self.source.head, key) != info:
            self.invalidate(key, observed=None, attempt=attempt)
            return "changed"
        if self.observe("policy_read", approved_metadata, self.kv, key) != meta:
            self.invalidate(key, observed=None, attempt=attempt)
            return "blocked"
        record = {"version": 1, "sha256": key, "verified_sha256": key,
                  "source_bucket": self.source.bucket, "source_generation": generation,
                  "bucket": self.destination.bucket, "key": key, "size": size,
                  "destination_version_id": version, "verified_at": int(time.time())}
        # Readiness PUT is another effect: a lost response can leave it in flight.
        # Retain exclusion until this exact publication is positively observed.
        upload_state["uncertain"] = True
        self.state.attempt_event(key, attempt, "readiness_put_intent", {"record": record})
        self.observe("readiness_write", self.kv.put, "b2-ready:" + key, record)
        self.state.attempt_event(key, attempt, "readiness_put_ack", {})
        published = self.observe("readiness_read", confirm_readback,
            lambda timeout: self.kv.snapshot("b2-ready:" + key, timeout=timeout))
        if published is None or published[0] != record:
            raise validation_error("readiness_publication", "readiness publication not confirmed")
        self.state.attempt_event(key, attempt, "readiness_confirmed", {"record": record, "kv_generation": published[1]})
        upload_state["uncertain"] = False
        # No cross-service transaction exists. Endpoint independently gates policy on
        # every request, including a vanish between this last check and publication.
        if self.observe("policy_read", approved_metadata, self.kv, key) != meta:
            self.invalidate(key, observed=published, attempt=attempt,
                allowed=lambda: self.observe("policy_read", approved_metadata, self.kv, key) is None)
            return "blocked"
        self.state.ready(key, record)
        self.metrics["copies_completed"] += 1
        return "ready"

    def cycle(self, *, max_objects, max_bytes, discovery_limit=None, notifications=None, demand=None, demand_only=False):
        if demand_only and notifications is not None:
            raise ValueError("demand-only cannot consume upload notifications")
        report = Counter()
        self.metrics.clear()
        demand_enabled = demand is not None or bool(self.state.db.execute("SELECT 1 FROM demand_queue LIMIT 1").fetchone())
        upload_enabled = notifications is not None or bool(self.state.db.execute("SELECT 1 FROM upload_queue LIMIT 1").fetchone())
        lanes = ["demand"] if demand_only else (["demand"] if demand_enabled else []) + (["uploads"] if upload_enabled else []) + ["history"]
        if max_objects < len(lanes):
            raise ValueError("scheduling needs one object slot per configured lane")
        for intake, label in [(demand, "demand"), (notifications, "notification")]:
            if intake is not None:
                try:
                    report.update(intake.ingest(self.state, min(max_objects, 100)))
                except Exception:
                    report[label + "_errors"] += 1
                    report["errors"] += 1
                finally:
                    if isinstance(intake, DemandHints):
                        report.update(intake.diagnostics)
        if not demand_only:
            try:
                keys, cursor = self.source.page(self.state.setting("cursor"), discovery_limit or max_objects)
                for key in keys:
                    if HEX.fullmatch(key):
                        self.state.remember(key)
                self.state.set_setting("cursor", cursor)
            except Exception:
                report["discovery_errors"] += 1
                report["errors"] += 1
        now = int(time.time())
        # A hint cannot bypass an upload's existing backoff, or vice versa.
        demands = [key for key in self.state.queued_demands(max_objects, now)
                   if not self.state.db.execute("SELECT 1 FROM upload_queue WHERE hash=? AND available_at>?", (key, now)).fetchone()]
        uploads = [(key, generation) for key, generation in self.state.queued_uploads(max_objects, now)
                   if not self.state.db.execute("SELECT 1 FROM demand_queue WHERE hash=? AND available_at>?", (key, now)).fetchone()]
        upload_generations = dict(uploads)
        partials = {p.stem for p in self.state.directory.glob("*.part") if HEX.fullmatch(p.stem)}
        history_order = []
        if not demand_only:
            history_partials = [key for key in sorted(partials) if not self.state.gate_deferred(key) and self.state.db.execute(
                "SELECT 1 FROM objects WHERE hash=? AND NOT EXISTS (SELECT 1 FROM upload_queue WHERE hash=?) AND NOT EXISTS (SELECT 1 FROM demand_queue WHERE hash=?)",
                (key, key, key)).fetchone()]
            historical = [row[0] for row in self.state.db.execute(
                "SELECT hash FROM objects WHERE NOT EXISTS (SELECT 1 FROM upload_queue WHERE upload_queue.hash=objects.hash) AND NOT EXISTS (SELECT 1 FROM demand_queue WHERE demand_queue.hash=objects.hash) AND NOT EXISTS (SELECT 1 FROM gate_backoff WHERE gate_backoff.hash=objects.hash AND available_at>?) ORDER BY checked,hash LIMIT ?",
                (now, max_objects))]
            # Alternate history's resumable and checked-order lanes independently
            # of wall-clock retry expiry. An hourly timer must not repeatedly pick
            # the same locked partial prefix ahead of every healthy original.
            history_groups = [history_partials, historical]
            history_turn = int(self.state.setting("history_turn") or 0) % 2
            self.state.set_setting("history_turn", str(1 - history_turn))
            if history_turn:
                history_groups.reverse()
            for index in range(max_objects):
                for group in history_groups:
                    if index < len(group) and group[index] not in history_order:
                        history_order.append(group[index])
        groups = {"demand": demands, "uploads": [key for key, _ in uploads],
                  "history": history_order[:max_objects]}
        for lane in ("demand", "uploads"):
            groups[lane].sort(key=lambda key: key not in partials)
        turn = int(self.state.setting("lane_turn") or 0) % len(lanes)
        self.state.set_setting("lane_turn", str((turn + 1) % len(lanes)))
        lanes = lanes[turn:] + lanes[:turn]
        candidates = []
        for index in range(max_objects):
            for lane in lanes:
                if index < len(groups[lane]) and groups[lane][index] not in candidates:
                    candidates.append(groups[lane][index])
        # Keep the lane shares: global partial sorting could take every slot
        # away from demand/uploads. Spool admission protects unfinished work.
        budget = Budget(max_bytes)
        for key in candidates[:max_objects]:
            generation = upload_generations.get(key)
            reconciles = key in demands
            result = "errors"
            self.failure_stage = None
            self.failure_detail = None
            self.control_failure_kind = None
            self.destination_upload_failure_kind = None
            try:
                image_observed = self.observe("readiness_read", self.kv.snapshot, "b2-ready:" + key) if generation is not None and self.kv is not None else None
                metadata = self.observe("policy_or_gate_read", self.kv.get, "blob:" + key) if generation is not None and self.kv is not None else None
                mime = metadata.get("type") if isinstance(metadata, dict) else None
                if isinstance(mime, str) and "/" in mime and not mime.startswith("video/"):
                    removed = self.invalidate(key, observed=image_observed,
                        allowed=lambda: self.observe("policy_or_gate_read", self.kv.get, "blob:" + key) == metadata)
                    result = "ignored" if removed else "changed"
                elif reconciles:
                    result = self.process(key, budget, reconcile=True)
                else:
                    result = self.process(key, budget)
                report[result] += 1
            except Exception as error:
                # SDK exceptions may contain signed URLs or identifiers. Only
                # fixed operation names cross the aggregate report boundary.
                report["errors"] += 1
                report["failure_" + (self.failure_stage or "validation_or_state")] += 1
                if self.control_failure_kind is not None:
                    report["failure_control_readiness_read_" + self.control_failure_kind] += 1
                if self.destination_upload_failure_kind is not None:
                    report["failure_destination_upload_" + self.destination_upload_failure_kind] += 1
                if self.failure_stage is None and type(error) is ValueError:
                    kind = getattr(error, "_b2_validation_kind", None)
                    if isinstance(kind, str) and kind in VALIDATION_FAILURES:
                        report["failure_validation_" + kind] += 1
                if self.failure_detail is not None:
                    report["failure_gate_claim_" + self.failure_detail] += 1
            finally:
                if result == "locked":
                    self.state.defer_gate(key)
                if generation is not None:
                    if result in ("ready", "missing", "oversized", "ignored", "terminal"):
                        self.state.finish_upload(key, generation)
                    else:
                        self.state.defer_upload(key, generation)
                if reconciles:
                    if result in ("ready", "missing", "oversized", "ignored", "terminal"):
                        self.state.finish_demand(key)
                    else:
                        self.state.defer_demand(key, locked=(demand_only and self.demand_scratch_dir is not None
                                                             and result == "locked"))
                self.state.checked(key)
        for lane, table, age_column in [("demand", "demand_queue", "created_at"),
                                         ("notification", "upload_queue", "created_at")]:
            count, oldest = self.state.db.execute(f"SELECT COUNT(*),MIN({age_column}) FROM {table}").fetchone()
            report[lane + "_pending"] = count
            report[lane + "_oldest_seconds"] = max(0, now - oldest) if oldest is not None else 0
        count = self.state.db.execute("SELECT COUNT(*) FROM objects").fetchone()[0]
        report["history_known"] = count
        oldest = self.state.db.execute("SELECT MIN(CASE WHEN checked_at>0 THEN checked_at ELSE first_seen END) FROM object_age").fetchone()[0]
        report["history_oldest_seconds"] = max(0, now - oldest) if oldest is not None else 0
        if demand_only:
            report["demand_gate_waiting"] = self.state.db.execute(
                "SELECT COUNT(*) FROM demand_queue JOIN gate_backoff USING(hash)").fetchone()[0]
        report["spool_bytes"] = sum(p.stat().st_size for p in self.state.directory.glob("*.part"))
        report["transfer_bytes_reserved"] = budget.used
        report.update(self.metrics)
        return dict(report)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


def unambiguous_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise control_validation_error("json_duplicate", "duplicate JSON object member")
        result[key] = value
    return result


class JsonHTTP:
    def __init__(self, headers=None):
        self.headers = headers or {}
        self.opener = urllib.request.build_opener(NoRedirect)

    def _http_error(self, error):
        return ControlAPIError(error.code)

    def request(self, url, method="GET", value=None, missing=False, conflict=False, headers=None, include_headers=False, max_response_bytes=MIB, timeout=30):
        body = json.dumps(value).encode() if value is not None else None
        request = urllib.request.Request(url, data=body, method=method,
                                         headers={**self.headers, "Content-Type": "application/json", **(headers or {})})
        try:
            with self.opener.open(request, timeout=timeout) as response:
                data = response.read(max_response_bytes + 1)
                if len(data) > max_response_bytes:
                    raise control_validation_error("response_too_large", "control response too large")
                value = json.loads(data, object_pairs_hook=unambiguous_json_object) if data else None
                return (value, response.headers) if include_headers else value
        except urllib.error.HTTPError as error:
            try:
                if missing and error.code == 404:
                    return None
                if conflict and error.code in (409, 412):
                    return False
                raise self._http_error(error) from None
            finally:
                error.close()


class ControlAPIError(RuntimeError):
    def __init__(self, status):
        self.status = status
        super().__init__("control API HTTP failure")


class DemandHints:
    """Bounded durable handoff. Hints request reconciliation, never authorize it."""
    def __init__(self, kv, pending_cap=10000):
        if type(pending_cap) is not int or not 1 <= pending_cap <= 100000:
            raise ValueError("invalid pending demand cap")
        self.kv, self.pending_cap = kv, pending_cap
        self.diagnostics = Counter()

    def ingest(self, state, limit):
        self.diagnostics.clear()
        self.operation = "demand_state"
        try:
            return self._ingest(state, limit)
        except Exception as error:
            self.diagnostics["failure_control_" + self.operation + "_" + control_failure(error)] += 1
            raise

    def _ingest(self, state, limit):
        report = Counter()
        cursor = state.setting("demand_cursor")
        self.operation = "demand_list"
        try:
            keys, cursor = self.kv.demand_page(cursor, min(limit, 100))
        except ControlAPIError as error:
            self.operation = "demand_state"
            if error.status == 400 and state.setting("demand_cursor") is not None:
                state.set_setting("demand_cursor", None)
            self.operation = "demand_list"
            raise
        for key in keys:
            report["demand_received"] += 1
            if not key.startswith(DEMAND_PREFIX) or not HEX.fullmatch(key[len(DEMAND_PREFIX):]):
                report["demand_unknown_key"] += 1
                continue
            try:
                self.operation = "demand_snapshot"
                snapshot = self.kv.snapshot(key)
            except Exception as error:
                # Retain this key for the next scan without letting an oversized
                # or unavailable value strand every later page indefinitely.
                report["demand_snapshot_errors"] += 1
                report["errors"] += 1
                self.diagnostics["failure_control_demand_snapshot_" + control_failure(error)] += 1
                continue
            if snapshot is None:
                continue
            record, generation = snapshot
            version = record.get("version") if isinstance(record, dict) else None
            if type(version) is int and version > 1:
                report["demand_future_schema"] += 1
                continue
            hash_key = key[len(DEMAND_PREFIX):]
            self.operation = "demand_state"
            if valid_hint(hash_key, record):
                if not state.queue_demand(hash_key, record, cap=self.pending_cap):
                    report["demand_saturated"] += 1
                    continue
                report["demand_enqueued"] += 1
            else:
                report["demand_invalid"] += 1
            self.operation = "demand_ack"
            if self.kv.delete_if_generation(key, generation):
                report["demand_acknowledged"] += 1
            else:
                report["demand_conflicts"] += 1
        # Retained/saturated entries are reconsidered at cursor wrap; no dropped
        # work and no unbounded rescanning of the first page in one invocation.
        self.operation = "demand_state"
        state.set_setting("demand_cursor", cursor)
        return dict(report)


class PubSubNotifications:
    """At-least-once hints; only SQLite commit permits acknowledgement."""
    def __init__(self, subscription, source_bucket, credentials, http=None):
        if not re.fullmatch(r"projects/[A-Za-z0-9][A-Za-z0-9._:-]*/subscriptions/[A-Za-z][A-Za-z0-9._~-]*", subscription):
            raise ValueError("invalid notification subscription")
        self.subscription, self.source_bucket = subscription, source_bucket
        self.credentials, self.http = credentials, http or JsonHTTP()

    def request(self, operation, value):
        if operation not in ("pull","acknowledge"):
            raise ValueError("unsupported notification operation")
        if not self.credentials.valid:
            from google.auth.transport.requests import Request
            self.credentials.refresh(Request())
        return self.http.request("https://pubsub.googleapis.com/v1/"+self.subscription+":"+operation,
                                 "POST",value,headers={"Authorization":"Bearer "+self.credentials.token})

    def ingest(self, state, limit):
        if type(limit) is not int or not 1<=limit<=1000:
            raise ValueError("invalid notification pull limit")
        reply = self.request("pull", {"maxMessages":limit,"returnImmediately":True})
        messages = reply.get("receivedMessages",[]) if isinstance(reply,dict) else None
        if not isinstance(messages,list) or len(messages)>limit:
            raise ValueError("invalid notification response")
        ack_ids, enqueued, ignored = [],0,0
        for message in messages:
            ack = message.get("ackId") if isinstance(message,dict) else None
            if not isinstance(ack,str) or not 1<=len(ack)<=4096:
                raise ValueError("missing notification acknowledgement")
            ack_ids.append(ack)
            envelope = message.get("message",{})
            attributes = envelope.get("attributes",{}) if isinstance(envelope,dict) else {}
            if not isinstance(attributes,dict):
                attributes = {}
            key, generation = attributes.get("objectId"), attributes.get("objectGeneration")
            if (attributes.get("eventType")=="OBJECT_FINALIZE" and attributes.get("bucketId")==self.source_bucket
                and isinstance(key,str) and HEX.fullmatch(key) and isinstance(generation,str)
                and re.fullmatch(r"[1-9][0-9]{0,29}",generation)):
                state.queue_upload(key,generation)
                enqueued += 1
            else:
                ignored += 1
        # Every queued item is committed before any message can leave Pub/Sub.
        if ack_ids:
            self.request("acknowledge", {"ackIds":ack_ids})
        return {"notifications_received":len(messages),"notifications_enqueued":enqueued,"notifications_ignored":ignored}


class FastlyKV:
    def __init__(self, store_id, token, http=None, released_parent_gates=False):
        if not re.fullmatch(r"[A-Za-z0-9_-]+", store_id):
            raise ValueError("invalid KV store id")
        self.base = "https://api.fastly.com/resources/stores/kv/" + store_id + "/keys/"
        self.http = http or JsonHTTP({"Fastly-Key": token})
        self.claim_failure = None
        self.released_parent_gates = released_parent_gates
        self.attempt_journal = None

    def journal(self, key, attempt, phase, payload):
        if self.attempt_journal is not None:
            self.attempt_journal(key, attempt, phase, payload)

    def url(self, key):
        return self.base + urllib.parse.quote(key, safe="")

    def get(self, key):
        if key.startswith(("quarantine:v1:", "b2-sync:v1:")):
            # HTTP 404 means no holds; a present JSON null is malformed, not absent.
            result = self.http.request(self.url(key), missing=True, include_headers=True)
            if result is None:
                return None
            record, _ = result
            return {} if record is None else record
        return self.http.request(self.url(key), missing=True)

    def put(self, key, value):
        if not key.startswith("b2-ready:") or not HEX.fullmatch(key[9:]):
            raise ValueError("only readiness keys may be written")
        self.http.request(self.url(key), "PUT", value)

    def delete(self, key):
        if not key.startswith("b2-ready:") or not HEX.fullmatch(key[9:]):
            raise ValueError("only readiness keys may be deleted")
        snapshot = self.snapshot(key)
        if snapshot is not None and not self.delete_if_generation(key, snapshot[1]):
            raise RuntimeError("readiness changed during deletion")

    def snapshot(self, key, *, timeout=30):
        if not ((key.startswith("b2-ready:") and HEX.fullmatch(key[9:]))
                or (key.startswith(DEMAND_PREFIX) and HEX.fullmatch(key[len(DEMAND_PREFIX):]))):
            raise ValueError("only readiness and demand snapshots are supported")
        result = self.http.request(self.url(key), missing=True, include_headers=True,
                                   max_response_bytes=4096, timeout=timeout)
        if result is None:
            return None
        value, headers = result
        generation = headers.get("generation")
        if not valid_generation(generation):
            raise control_validation_error("generation_missing" if generation is None else "generation_invalid",
                                           "snapshot generation unavailable")
        # A present null must not look like an absent readiness/hint.
        return ({} if value is None else value), generation

    def delete_if_generation(self, key, generation):
        if not valid_generation(generation):
            raise ValueError("conditional deletion requires a generation")
        if not ((key.startswith("b2-ready:") and HEX.fullmatch(key[9:]))
                or (key.startswith(DEMAND_PREFIX) and HEX.fullmatch(key[len(DEMAND_PREFIX):]))):
            raise ValueError("conditional deletion namespace denied")
        return self.http.request(self.url(key), "DELETE", missing=True, conflict=True,
                                 headers={"if-generation-match": generation}) is not False

    def demand_page(self, cursor, limit):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("demand page limit must be 1..100")
        # The control API rejects colons in list prefixes (verified against live API).
        params = {"prefix": "b2-demand", "limit": limit}
        if cursor is not None:
            if not isinstance(cursor, str) or not 1 <= len(cursor) <= 4096:
                raise control_validation_error("cursor_invalid", "invalid demand cursor")
            params["cursor"] = cursor
        reply = self.http.request(self.base.rstrip("/") + "?" + urllib.parse.urlencode(params))
        keys = reply.get("data") if isinstance(reply, dict) else None
        meta = reply.get("meta", {}) if isinstance(reply, dict) else {}
        if not isinstance(keys, list) or len(keys) > limit or not isinstance(meta, dict):
            raise control_validation_error("list_invalid", "invalid demand listing")
        next_cursor = meta.get("next_cursor")
        if next_cursor is not None and (not isinstance(next_cursor, str) or len(next_cursor) > 4096):
            raise control_validation_error("cursor_invalid", "invalid next demand cursor")
        if any(not isinstance(k, str) or not k.startswith("b2-demand") or len(k) > 1024 for k in keys):
            raise control_validation_error("list_invalid", "out-of-prefix demand listing")
        return keys, next_cursor or None

    def claim_request(self, phase, operation, *args, **kwargs):
        """Classify the existing request without retrying or exposing its error."""
        try:
            return operation(*args, **kwargs)
        except ControlAPIError:
            self.claim_failure = phase + "_http"
            raise
        except (OSError, http.client.HTTPException):
            self.claim_failure = phase + "_transport"
            raise
        except ValueError:
            self.claim_failure = phase + "_response_invalid"
            raise

    def confirm_claim(self, key, expected):
        """Confirm only this claim; absent reads never repeat the add."""
        generation = None
        def read(timeout):
            nonlocal generation
            result = self.http.request(self.url(key), missing=True, include_headers=True,
                                       max_response_bytes=4096, timeout=timeout)
            if result is None:
                return None
            value, headers = result
            if not valid_generation(headers.get("generation")):
                raise ValueError("copy gate generation unavailable")
            generation = headers["generation"]
            # A present null/empty body is terminal malformed state, not 404.
            return {} if value is None else value
        observed = confirm_readback(read)
        if observed == expected:
            self.journal(key[len("b2-sync:v1:"):], expected["attempt_id"], "claim_confirmed", {"gate_generation": generation})
        return observed

    def claim_copy(self, key, attempt):
        self.claim_failure = None
        if not HEX.fullmatch(key):
            raise ValueError("invalid copy gate hash")
        value = {"state": "copying", "attempt_id": attempt}
        url, headers = self.url("b2-sync:v1:" + key) + "?add=true", {}
        if self.released_parent_gates:
            snapshot = self.http.request(self.url("b2-sync:v1:" + key), missing=True, include_headers=True, max_response_bytes=4096)
            if snapshot is not None:
                record, observed_headers = snapshot
                if not released_parent_gate(record) or record["settled_attempt_id"] == attempt:
                    return False
                generation = observed_headers.get("generation")
                if not valid_generation(generation) or str(int(generation)) != generation:
                    raise ValueError("copy gate generation unavailable")
                url, headers = self.url("b2-sync:v1:" + key), {"if-generation-match": generation}
        result = self.claim_request("add", self.http.request, url, "PUT", value, conflict=True, headers=headers)
        self.journal(key, attempt, "claim_ack", {"accepted": result is not False})
        if result is False:
            return False
        observed = self.claim_request("confirm", self.confirm_claim, "b2-sync:v1:" + key, value)
        if observed != value:
            # Only HTTP 404 may exhaust the absent-read confirmation budget.
            if observed is None:
                self.claim_failure = "confirm_absent"
            elif isinstance(observed, dict) and observed.get("state") == "erasing":
                self.claim_failure = "confirm_erasing"
            elif (isinstance(observed, dict) and observed.get("state") == "copying"
                  and isinstance(observed.get("attempt_id"), str)
                  and observed["attempt_id"] != attempt):
                self.claim_failure = "confirm_wrong_owner"
            else:
                self.claim_failure = "confirm_other"
            raise ValueError("copy gate acquisition not confirmed")
        return True

    def release_copy(self, key, attempt):
        if not HEX.fullmatch(key):
            raise ValueError("invalid copy gate hash")
        gate = "b2-sync:v1:" + key
        value, headers = self.http.request(self.url(gate), include_headers=True)
        if value != {"state": "copying", "attempt_id": attempt}:
            raise ValueError("copy gate ownership lost")
        generation = headers.get("generation")
        if not isinstance(generation, str) or not re.fullmatch(r"[0-9]+", generation) or not 0 < int(generation) < 2 ** 64:
            raise ValueError("copy gate generation unavailable")
        receipt = {"gate_generation": generation, "mode": "released" if self.released_parent_gates else "delete"}
        if self.released_parent_gates:
            if str(int(generation)) != generation:
                raise ValueError("copy gate generation unavailable")
            self.journal(key, attempt, "release_send", receipt)
            self.http.request(self.url(gate), "PUT", {
                "state": "released", "version": 1, "settled_attempt_id": attempt,
                "released_from_generation": generation,
            }, headers={"if-generation-match": generation})
        else:
            self.journal(key, attempt, "release_send", receipt)
            self.http.request(self.url(gate), "DELETE", headers={"if-generation-match": generation})
        self.journal(key, attempt, "release_ack", receipt)


class GCSSource:
    def __init__(self, bucket, client):
        self.bucket, self.client = bucket, client
        self.handle = client.bucket(bucket)

    def head(self, key):
        blob = self.handle.get_blob(key, timeout=30, retry=None)
        return {"generation": str(blob.generation), "size": blob.size} if blob else None

    def read(self, key, generation, start, length):
        # Read current live object with generation precondition, not a stale retained
        # generation. raw_download prevents transparent decompression changing bytes.
        return self.handle.blob(key).download_as_bytes(start=start, end=start + length - 1,
                   if_generation_match=int(generation), raw_download=True, checksum=None,
                   timeout=30, retry=None)

    def page(self, cursor, limit):
        blobs = self.client.list_blobs(self.bucket, page_token=cursor, page_size=limit,
                                      max_results=limit, timeout=30, retry=None)
        page = next(blobs.pages, None)
        if page is None:
            return [], None
        return [blob.name for blob in page], blobs.next_page_token


class B2Destination:
    def __init__(self, bucket, client):
        self.bucket, self.client = bucket, client

    def upload(self, key, path, size):
        # Bounded originals use one PUT. No managed multipart/retry worker can
        # silently exceed the reservation or create abandoned multipart uploads.
        with path.open("rb") as handle:
            result = self.client.put_object(Bucket=self.bucket, Key=key, Body=handle,
                       ContentLength=size, ContentType="application/octet-stream")
        return result.get("VersionId")

    def read(self, key, version, start, length, total_size):
        result = self.client.get_object(Bucket=self.bucket, Key=key, VersionId=version,
                   Range=f"bytes={start}-{start + length - 1}")
        body = result["Body"]
        try:
            if result.get("VersionId") != version or result.get("ContentLength") != length:
                raise ValueError("destination version or length mismatch")
            if result.get("ContentRange") != f"bytes {start}-{start + length - 1}/{total_size}":
                raise ValueError("destination range mismatch")
            return body.read(length + 1)
        finally:
            body.close()

    def exists(self, key, version, size):
        from botocore.exceptions import ClientError
        try:
            result = self.client.head_object(Bucket=self.bucket, Key=key, VersionId=version)
        except ClientError as error:
            # HEAD has no XML body: S3-compatible providers can return a generic
            # 404 rather than a modeled NoSuchVersion exception. No other failure
            # is evidence of absence, especially auth, throttling and transport.
            status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            code = error.response.get("Error", {}).get("Code")
            if status == 404 and code in ("404", "NoSuchKey", "NoSuchVersion", "NotFound"):
                return False
            raise
        if result.get("VersionId") != version or result.get("ContentLength") != size:
            raise ValueError("destination probe version or size mismatch")
        return True


def private_b2_endpoint(bucket, bucket_id, key_id, key, http_factory=JsonHTTP):
    """Verify actual private bucket identity and obtain its S3 endpoint, read-only."""
    auth_header = base64.b64encode((key_id + ":" + key).encode()).decode()
    auth = http_factory({"Authorization": "Basic " + auth_header}).request(
        "https://api.backblazeb2.com/b2api/v4/b2_authorize_account")
    storage = auth["apiInfo"]["storageApi"]
    endpoint = storage["s3ApiUrl"]
    if not re.fullmatch(r"https://s3\.[a-z0-9-]+\.backblazeb2\.com", endpoint):
        raise ValueError("unexpected B2 S3 endpoint")
    if not re.fullmatch(r"https://api[0-9]+\.backblazeb2\.com", storage["apiUrl"]):
        raise ValueError("unexpected B2 control endpoint")
    result = http_factory({"Authorization": auth["authorizationToken"]}).request(
        storage["apiUrl"] + "/b2api/v4/b2_list_buckets", "POST",
        {"accountId": auth["accountId"], "bucketId": bucket_id})
    buckets = result.get("buckets", [])
    if len(buckets) != 1 or buckets[0].get("bucketName") != bucket or buckets[0].get("bucketId") != bucket_id or buckets[0].get("bucketType") != "allPrivate":
        raise ValueError("destination is not the configured private erasure bucket")
    lock = buckets[0].get("fileLockConfiguration") or {}
    value = lock.get("value") or {}
    retention = value.get("defaultRetention") or {}
    if lock.get("isClientAuthorizedToRead") is not True or value.get("isFileLockEnabled") is not False or "mode" not in retention or retention["mode"] is not None:
        raise ValueError("destination retention must be visible and Object Lock disabled")
    return endpoint


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-bucket", required=True)
    parser.add_argument("--destination-bucket", required=True)
    parser.add_argument("--destination-bucket-id", required=True)
    parser.add_argument("--erasure-bucket", required=True)
    parser.add_argument("--erasure-bucket-id", required=True)
    parser.add_argument("--kv-store-id", required=True)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--notification-subscription", help="Dedicated GCS OBJECT_FINALIZE subscription; disabled by default")
    parser.add_argument("--demand-intake", action="store_true", help="Intake bounded demand hints; disabled by default. Committed demand is processed even when intake is off.")
    parser.add_argument("--demand-only", action="store_true", help="Process demand only, without source listing or history; requires --demand-intake and excludes upload notifications")
    parser.add_argument("--demand-scratch-dir", type=Path,
                        help="Separate per-job volume for one fresh demand download, requires --demand-only")
    parser.add_argument("--released-parent-gates", action="store_true", help="Use reviewed shared-gate CAS protocol; disabled until all consumers/writers are compatible and legacy releases drained")
    parser.add_argument("--max-pending-demand", type=int, default=10000)
    parser.add_argument("--discovery-limit", type=int, help="Source names discovered per pass (1..1000); defaults to max-objects")
    parser.add_argument("--max-objects", type=int, default=10)
    parser.add_argument("--max-bytes", type=int, default=256 * MIB)
    parser.add_argument("--max-object-bytes", type=int, default=64 * MIB)
    parser.add_argument("--max-spool-bytes", type=int, default=256 * MIB)
    parser.add_argument("--chunk-bytes", type=int, default=MIB)
    args = parser.parse_args(argv)
    if (args.destination_bucket, args.destination_bucket_id) != (args.erasure_bucket, args.erasure_bucket_id):
        parser.error("destination must equal the configured all-version erasure bucket")
    if any(getattr(args, name) <= 0 for name in ("max_objects", "max_bytes", "max_object_bytes", "max_spool_bytes", "chunk_bytes")):
        parser.error("all budgets must be positive")
    if args.max_object_bytes > 64 * MIB or args.chunk_bytes > MIB:
        parser.error("canary ceiling is 64 MiB per original and 1 MiB per chunk")
    if args.max_bytes < 2 * args.max_object_bytes or args.max_spool_bytes < args.max_object_bytes:
        parser.error("budgets must permit upload plus verification of one maximum-sized object")
    if args.discovery_limit is not None and not 1<=args.discovery_limit<=1000:
        parser.error("discovery limit must be between 1 and 1000")
    if args.notification_subscription and args.max_objects<2:
        parser.error("notification scheduling requires at least two object slots")
    if not 1 <= args.max_objects <= 1000 or not 1 <= args.max_pending_demand <= 100000:
        parser.error("object slots must be 1..1000 and pending demand cap 1..100000")
    if args.demand_intake and not args.demand_only and args.max_objects < (3 if args.notification_subscription else 2):
        parser.error("demand scheduling needs one object slot per configured lane")
    if args.demand_only and (not args.demand_intake or args.notification_subscription):
        parser.error("demand-only requires --demand-intake and excludes upload notifications")
    if args.demand_scratch_dir is not None:
        if not args.demand_only or args.max_bytes < 3 * args.max_object_bytes:
            parser.error("demand scratch requires demand-only and a complete read, upload and verification budget")
        scratch = args.demand_scratch_dir.resolve()
        state_root = args.state_dir.resolve()
        if (not scratch.is_dir() or scratch.is_relative_to(state_root)
                or state_root.is_relative_to(scratch)):
            parser.error("demand scratch requires a separate existing directory")
    os.umask(0o077)
    args.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (args.state_dir / "worker.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        state = State(args.state_dir)
        try:
            state.bind({"source": args.source_bucket, "destination": args.destination_bucket,
                        "bucket_id": args.destination_bucket_id, "kv_store": args.kv_store_id})
            from google.cloud import storage
            import boto3
            from botocore.config import Config
            key_id, key = os.environ["B2_APPLICATION_KEY_ID"], os.environ["B2_APPLICATION_KEY"]
            endpoint = private_b2_endpoint(args.destination_bucket, args.destination_bucket_id, key_id, key)
            client = boto3.client("s3", endpoint_url=endpoint,
                     region_name=endpoint.split(".")[1], aws_access_key_id=key_id,
                     aws_secret_access_key=key, config=Config(signature_version="s3v4",
                       retries={"total_max_attempts": 1}, connect_timeout=10, read_timeout=30,
                       s3={"addressing_style": "path"}, request_checksum_calculation="when_required",
                       response_checksum_validation="when_required"))
            worker = Worker(GCSSource(args.source_bucket, storage.Client()),
                        B2Destination(args.destination_bucket, client),
                        FastlyKV(args.kv_store_id, os.environ["FASTLY_API_TOKEN"], released_parent_gates=args.released_parent_gates), state,
                        max_object_bytes=args.max_object_bytes, chunk_bytes=args.chunk_bytes,
                        max_spool_bytes=args.max_spool_bytes, demand_scratch_dir=args.demand_scratch_dir)
            notifications = None
            if args.notification_subscription:
                bound = state.setting("notification_subscription")
                if bound is not None and bound != args.notification_subscription:
                    raise ValueError("state belongs to another notification subscription")
                state.set_setting("notification_subscription",args.notification_subscription)
                import google.auth
                credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/pubsub"])
                notifications = PubSubNotifications(args.notification_subscription,args.source_bucket,credentials)
            report = worker.cycle(max_objects=args.max_objects, max_bytes=args.max_bytes,
                                  discovery_limit=args.discovery_limit, notifications=notifications,
                                  demand=DemandHints(worker.kv, args.max_pending_demand) if args.demand_intake else None,
                                  demand_only=args.demand_only)
            print(json.dumps(report, sort_keys=True))
            return 1 if report.get("errors") else 0
        finally:
            state.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        print("Mirror failed; inspect configuration and retry. Provider details suppressed.", file=sys.stderr)
        sys.exit(1)
